import type { NativeIdentity } from "./identity.ts";
import type { Spec as Transport } from "../NativeFirstPartyTransport.ts";
import type { SessionVaultNative } from "./session-coordinator.ts";
import { createAccountCatalog } from "./account-catalog.ts";
import {
  createFirstPartyClientCore,
  firstPartyStorageNamespace,
  type FirstPartyClientConfiguration,
  type FirstPartyClientPorts,
} from "./client.ts";
import { FirstPartyClientError } from "./errors.ts";
import { createNativeProtocolTransport } from "./native-transport.ts";
import { createNativeBrowser } from "./native-browser.ts";
// Share the short catalog read across a namespace. Each account has its own
// preparation queue, and resource HTTP starts after that queue releases.
const requestQueues = new Map<
  string,
  {
    catalogTail: Promise<void>;
    slotTails: Map<string, Promise<void>>;
    epochs: Map<string, object>;
  }
>();

export type NativeFirstPartyConfiguration = Omit<
  FirstPartyClientConfiguration,
  "provider" | "storageNamespace" | "accessibility"
> & {
  storageNamespace?: string;
  /** Explicit software evidence for development on either platform; never a fallback. */
  provider?: "hardware" | "development";
  /** Required on Android; never selects a software-key fallback. */
  android?: { cloudProjectNumber: string; securityLevel: "tee" | "strongbox" };
};

/** Both platform compositions own the same catalog, leases and lifecycle.
 * This native-port seam is internal, never consumer-supplied storage/crypto. */
export function createNativeLifecycle(
  config: FirstPartyClientConfiguration,
  native: { transport: Transport; vault: SessionVaultNative },
  keys: (ports: {
    aliases: ReturnType<typeof createAccountCatalog>["aliases"];
    send: FirstPartyClientPorts["send"];
  }) => FirstPartyClientPorts["keys"],
  imports?: { normalizeReference(identity: NativeIdentity): NativeIdentity },
) {
  const transport = createNativeProtocolTransport(native.transport, config);
  const core = createFirstPartyClientCore(config, {
    ...transport,
    vault: native.vault,
    browser: createNativeBrowser(
      native.transport,
      config.allowInsecureLoopback,
    ),
    keys: keys({
      aliases: (slot) => catalog.aliases(slot),
      send: transport.send,
    }),
  });
  const catalog: ReturnType<typeof createAccountCatalog> = createAccountCatalog(
    {
      namespace: firstPartyStorageNamespace(config),
      vault: native.vault,
      randomToken: () => native.transport.randomToken(),
      inspect: (slot) => core.inspect(slot),
      beginRecovery: (slot, allowEmptyImport) =>
        core.beginRecovery(slot, allowEmptyImport),
      readIdentity: async (slot) => {
        const identity = await core.readIdentity(slot);
        return identity && imports
          ? imports.normalizeReference(identity)
          : identity;
      },
      installRetainedIdentity: (slot, identity) => {
        if (!imports) throw new FirstPartyClientError("invalid_request");
        return core.installRetainedIdentity(slot, identity);
      },
    },
  );
  const namespace = firstPartyStorageNamespace(config);
  let queue = requestQueues.get(namespace);
  if (!queue) {
    queue = {
      catalogTail: Promise.resolve(),
      slotTails: new Map(),
      epochs: new Map(),
    };
    requestQueues.set(namespace, queue);
  }
  const requests = queue;
  const settle = () => undefined;

  // Catalog membership reads share one vault record across all slots. Release
  // that record before starting any account-specific work.
  function requireSlot(slot: string, ensureCurrent?: () => void) {
    const result = requests.catalogTail.then(() => {
      ensureCurrent?.();
      return catalog.require(slot);
    });
    requests.catalogTail = result.then(settle, settle);
    return result;
  }

  // The durable retired and superseded identity markers fence any operations
  // already past this check.
  function checked<Args extends unknown[], Result>(
    operation: (slot: string, ...args: Args) => Promise<Result>,
  ) {
    return async (slot: string, ...args: Args): Promise<Result> => {
      await requireSlot(slot);
      return operation(slot, ...args);
    };
  }
  function invalidateQueued<Args extends unknown[], Result>(
    operation: (slot: string, ...args: Args) => Promise<Result>,
  ) {
    const run = checked(operation);
    return (slot: string, ...args: Args) => {
      requests.epochs.set(slot, {});
      return run(slot, ...args);
    };
  }
  function ordered<Args extends unknown[], Result>(
    operation: (slot: string, ...args: Args) => Promise<Result>,
    signalFor: (...args: Args) => AbortSignal | undefined,
  ) {
    return (slot: string, ...args: Args): Promise<Result> => {
      const epoch = requests.epochs.get(slot);
      const signal = signalFor(...args);
      const ensureCurrent = () => {
        if (signal?.aborted || epoch !== requests.epochs.get(slot))
          throw new FirstPartyClientError("cancelled");
      };
      if (signal?.aborted)
        return Promise.reject(new FirstPartyClientError("cancelled"));

      let running = false;
      const previous = requests.slotTails.get(slot) ?? Promise.resolve();
      const result = previous.then(async () => {
        ensureCurrent();
        await requireSlot(slot, ensureCurrent);
        ensureCurrent();
        running = true;
        return operation(slot, ...args);
      });
      const tail = result.then(settle, settle);
      requests.slotTails.set(slot, tail);
      void tail.then(() => {
        if (requests.slotTails.get(slot) === tail)
          requests.slotTails.delete(slot);
      });

      if (!signal) return result;
      let abort!: () => void;
      const cancelled = new Promise<never>((_resolve, reject) => {
        abort = () => {
          // Once running, the operation owns cancellation and lease cleanup.
          if (!running) reject(new FirstPartyClientError("cancelled"));
        };
        signal.addEventListener("abort", abort, { once: true });
      });
      return Promise.race([result, cancelled]).finally(() => {
        signal.removeEventListener("abort", abort);
      });
    };
  }
  const prepareResource = ordered(
    core.prepareFetch.bind(core),
    (_url, input) => input?.signal,
  );
  return {
    catalog,
    client: {
      accounts: {
        create: () => catalog.create(),
        list: () => catalog.list(),
        forget: (slot: string) => catalog.forget(slot),
        recover: (slot: string) => catalog.recover(slot),
      },
      start: async (slot: string, signal?: AbortSignal) => {
        const ensureNotAborted = () => {
          if (signal?.aborted) throw new FirstPartyClientError("cancelled");
        };
        ensureNotAborted();
        await requireSlot(slot, ensureNotAborted);
        ensureNotAborted();
        requests.epochs.set(slot, {});
        return core.start(slot, signal);
      },
      respond: checked(core.respond.bind(core)),
      openBrowser: checked(core.openBrowser.bind(core)),
      restore: ordered(
        core.restore.bind(core),
        (signal?: AbortSignal) => signal,
      ),
      // Queue epochs only supersede preparation. The core owns response
      // cancellation for sign-out, independently of starting a sign-in.
      fetch: async (...args: Parameters<typeof core.fetch>) => {
        const [slot] = args;
        const epoch = requests.epochs.get(slot);
        const send = await prepareResource(...args);
        if (epoch !== requests.epochs.get(slot))
          throw new FirstPartyClientError("cancelled");
        return send();
      },
      cancel: invalidateQueued(core.cancel.bind(core)),
      logout: invalidateQueued(core.logout.bind(core)),
      retire: invalidateQueued(core.retire.bind(core)),
    },
  };
}
