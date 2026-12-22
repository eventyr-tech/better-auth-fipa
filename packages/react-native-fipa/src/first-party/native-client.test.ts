import { randomBytes } from "node:crypto";
import type { Spec as NativeTransport } from "../NativeFirstPartyTransport.ts";
import {
  createMemorySessionVault,
  createMemorySessionVaultCollection,
} from "../test-fixtures/session-vault.ts";
import { firstPartyStorageNamespace } from "./client.ts";
import { commonIdentitySchema } from "./identity.ts";
import { createNativeLifecycle } from "./native-lifecycle.ts";
import type { SessionVaultNative } from "./session-coordinator.ts";
import { afterEach, describe, expect, it, vi } from "vitest";

const config = {
  issuer: "https://issuer.example/api/auth",
  clientId: "mobile",
  applicationId: "TEAM.application",
  environment: "production" as const,
  scopes: ["offline_access"],
  resources: [],
};

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((complete) => {
    resolve = complete;
  });
  return { promise, resolve };
}

async function nativeSessions(send: NativeTransport["send"]) {
  const randomToken = () =>
    Promise.resolve(randomBytes(32).toString("base64url"));
  const nativeConfig = {
    ...config,
    provider: "app-attest",
    storageNamespace: await randomToken(),
  };
  const namespace = firstPartyStorageNamespace(nativeConfig);
  const vault = createMemorySessionVaultCollection();
  const transport = {
    randomToken,
    send,
    cancel: async () => {},
  } as unknown as NativeTransport;
  const compose = () =>
    createNativeLifecycle(
      nativeConfig,
      { transport, vault: vault.native },
      () => ({
        identitySchema: commonIdentitySchema,
        prepare: () => Promise.reject(new Error("expected a saved credential")),
        assertAvailable: async () => {},
        remove: async () => {},
        proof: () => Promise.resolve("test-proof"),
        admission: () =>
          Promise.reject(new Error("expected an existing sign-in")),
      }),
    ).client;
  const client = compose();
  const addAccount = async (subject: string) => {
    const { slotId } = await client.accounts.create();
    const record = vault.record(namespace, slotId).record;
    const account = { subject, credentialId: subject + "-credential" };
    record.identityJSON = JSON.stringify({
      version: 1,
      dpopAlias: slotId,
      dpopJkt: await randomToken(),
      providerKeyId: "test-key",
      providerScope: slotId,
      account,
    });
    record.sessionJSON = JSON.stringify({
      version: 1,
      phase: "active",
      authSession: subject + "-session",
      refreshToken: subject,
      scopes: ["offline_access"],
      account,
    });
    record.recoverySessionJSON = record.sessionJSON;
    return { slotId, record };
  };
  return { client, compose, addAccount };
}

function issuedTokens(subject: string) {
  return {
    token_type: "DPoP",
    access_token: subject + "-access",
    expires_in: 3600,
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    refresh_token: subject + "-rotated-refresh",
    scope: "offline_access",
    first_party_account: {
      sub: subject,
      credential_id: subject + "-credential",
    },
  };
}

it("shares a refresh across clients without holding the vault during resource HTTP", async () => {
  const refreshing = deferred();
  const allowRefresh = deferred();
  const loadingResource = deferred();
  const allowResource = deferred();
  const send = vi.fn(async (_requestId: string, url: string) => {
    let payload: unknown = { ok: true };
    if (url.endsWith("/oauth2/token")) {
      refreshing.resolve();
      await allowRefresh.promise;
      payload = issuedTokens("test-user");
    } else if (url.endsWith("/slow-resource")) {
      loadingResource.resolve();
      await allowResource.promise;
    }
    return {
      url,
      status: 200,
      headersJSON: "{}",
      body: JSON.stringify(payload),
    };
  });
  const {
    client: firstClient,
    compose,
    addAccount,
  } = await nativeSessions(send);
  const { slotId, record } = await addAccount("test-user");

  const slow = firstClient.fetch(
    slotId,
    "https://issuer.example/slow-resource",
  );
  await refreshing.promise;
  const fast = compose().fetch(slotId, "https://issuer.example/fast-resource");
  const settled = Promise.allSettled([fast, slow]);
  try {
    expect(record.preserveSession).toBe(false);
    allowRefresh.resolve();
    await loadingResource.promise;
    await expect(fast).resolves.toMatchObject({ status: 200 });
    expect(record.lease).toBeNull();
    expect(
      send.mock.calls.filter(([, url]) => url.endsWith("/oauth2/token")),
    ).toHaveLength(1);
  } finally {
    allowRefresh.resolve();
    allowResource.resolve();
    await settled;
  }
  await expect(slow).resolves.toMatchObject({ status: 200 });
});

it.each([false, true])(
  "returns a committed protected write after sign-in is attempted (pre-aborted: %s)",
  async (aborted) => {
    const writeCommitted = deferred();
    const allowResponse = deferred();
    const send = vi.fn<NativeTransport["send"]>(async (_requestId, url) => {
      if (!url.endsWith("/oauth2/token")) {
        writeCommitted.resolve();
        await allowResponse.promise;
        return {
          url,
          status: 201,
          headersJSON: "{}",
          body: '{"written":true}',
        };
      }
      return {
        url,
        status: 200,
        headersJSON: "{}",
        body: JSON.stringify(issuedTokens("account")),
      };
    });
    const { client, compose, addAccount } = await nativeSessions(send);
    const { slotId } = await addAccount("account");
    await client.restore(slotId);

    const written = client.fetch(slotId, "https://issuer.example/write", {
      method: "POST",
      body: '{"value":1}',
    });
    const result = written.catch((error: unknown) => error);
    await writeCommitted.promise;
    const controller = new AbortController();
    if (aborted) controller.abort();
    try {
      await expect(
        compose().start(slotId, controller.signal),
      ).rejects.toMatchObject({
        code: aborted ? "cancelled" : "operation_failed",
      });
    } finally {
      allowResponse.resolve();
    }
    await expect(result).resolves.toMatchObject({
      status: 201,
      body: '{"written":true}',
    });
    expect(
      send.mock.calls.filter(([, url]) => url.endsWith("/write")),
    ).toHaveLength(1);
  },
);

it("lets another account proceed and aborts queued work during a slow refresh", async () => {
  const refreshing = deferred();
  const allowRefresh = deferred();
  const send = vi.fn<NativeTransport["send"]>(
    async (_requestId, url, _method, _headers, body) => {
      let payload: unknown = { ok: true };
      if (url.endsWith("/oauth2/token")) {
        const subject = new URLSearchParams(body ?? "").get("refresh_token");
        if (subject === "slow-account") {
          refreshing.resolve();
          await allowRefresh.promise;
        }
        if (!subject) throw new Error("expected a saved refresh token");
        payload = issuedTokens(subject);
      }
      return {
        url,
        status: 200,
        headersJSON: "{}",
        body: JSON.stringify(payload),
      };
    },
  );
  const { client, compose, addAccount } = await nativeSessions(send);
  const slow = await addAccount("slow-account");
  const fast = await addAccount("fast-account");
  const otherClient = compose();
  await otherClient.restore(fast.slotId);
  const pending = client.restore(slow.slotId);
  await refreshing.promise;

  const cancel = new AbortController();
  const queued = otherClient.fetch(
    slow.slotId,
    "https://issuer.example/queued",
    {
      signal: cancel.signal,
    },
  );
  const aborted = queued.catch((error: unknown) => error);
  const independent = otherClient.fetch(
    fast.slotId,
    "https://issuer.example/independent",
  );
  const settled = Promise.allSettled([pending, queued, independent]);
  try {
    cancel.abort();
    // A turn of the event loop is enough for local vault work. The slow
    // account's transport stays blocked until after these observations.
    const nextTurn = new Promise<"pending">((resolve) =>
      setTimeout(() => resolve("pending"), 0),
    );
    const [abortResult, independentResult] = await Promise.all([
      Promise.race([aborted, nextTurn]),
      Promise.race([independent, nextTurn]),
    ]);
    expect(abortResult).toMatchObject({ code: "cancelled" });
    expect(independentResult).toMatchObject({ status: 200 });
  } finally {
    allowRefresh.resolve();
    await settled;
  }

  await client.fetch(slow.slotId, "https://issuer.example/after-refresh");
  expect(send.mock.calls.map(([, url]) => url)).not.toContain(
    "https://issuer.example/queued",
  );
  expect(
    send.mock.calls.filter(([, url]) => url.endsWith("/oauth2/token")),
  ).toHaveLength(2);
});

async function load(
  platform: string,
  absent?: string,
  modules: Record<string, unknown> = {},
) {
  const storage = new Map<string, string>();
  vi.doMock("@react-native-async-storage/async-storage", () => ({
    default: {
      getItem: (key: string) => Promise.resolve(storage.get(key) ?? null),
      setItem: (key: string, value: string) => {
        storage.set(key, value);
        return Promise.resolve();
      },
    },
  }));
  vi.resetModules();
  const get = vi.fn((name: string) =>
    name === absent ? null : (modules[name] ?? {}),
  );
  vi.doMock("react-native", () => ({
    Platform: { OS: platform },
    TurboModuleRegistry: { get },
  }));
  return { ...(await import("../first-party.ts")), get };
}
afterEach(() => {
  vi.doUnmock("react-native");
  vi.doUnmock("@react-native-async-storage/async-storage");
  vi.resetModules();
});

describe("default native first-party entry", () => {
  it.each(["web", "windows"])(
    "does not claim support or use a JS fallback on %s",
    async (platform) => {
      const { createNativeFirstPartyClient } = await load(platform);
      expect(() => createNativeFirstPartyClient(config)).toThrow(
        expect.objectContaining({ code: "unsupported_platform" }),
      );
    },
  );
  it.each([
    "DeviceAttestationAppAttest",
    "DeviceAttestationFirstPartyTransport",
    "DeviceAttestationSessionVault",
  ])("requires the compiled %s module", async (absent) => {
    const { createNativeFirstPartyClient } = await load("ios", absent);
    expect(() => createNativeFirstPartyClient(config)).toThrow(
      expect.objectContaining({ code: "native_unavailable" }),
    );
  });
  it("composes only the installed native modules without creating keys on construction", async () => {
    const { createNativeFirstPartyClient, get } = await load("ios");
    const sdk = createNativeFirstPartyClient(config);
    expect(typeof sdk.accounts.create).toBe("function");
    expect(typeof sdk.fetch).toBe("function");
    expect(get.mock.calls.map(([name]) => name).sort()).toEqual(
      [
        "DeviceAttestationAppAttest",
        "DeviceAttestationAndroidIntegrity",
        "DeviceAttestationAndroidVaultRecovery",
        "DeviceAttestationFirstPartyTransport",
        "DeviceAttestationSessionVault",
      ].sort(),
    );
  });
  it("rejects invalid configuration before using any native module", async () => {
    const { createNativeFirstPartyClient } = await load("ios");
    expect(() =>
      createNativeFirstPartyClient({
        ...config,
        issuer: "http://remote.example",
      }),
    ).toThrow(expect.objectContaining({ code: "invalid_configuration" }));
  });
});

describe("Android native first-party entry", () => {
  const android = {
    ...config,
    applicationId: "com.example.app",
    android: { cloudProjectNumber: "123456789", securityLevel: "tee" as const },
  };
  it("composes the native Android lifecycle and storage recovery", async () => {
    const { createNativeFirstPartyClient } = await load("android");
    const sdk = createNativeFirstPartyClient(android);
    expect(typeof sdk.start).toBe("function");
    expect("importIOSKeys" in sdk.accounts).toBe(false);
    expect(
      "storage" in sdk &&
        typeof (sdk.storage as { prepareRecovery: unknown }).prepareRecovery,
    ).toBe("function");
  });
  it.each([
    "DeviceAttestationAndroidIntegrity",
    "DeviceAttestationAndroidVaultRecovery",
    "DeviceAttestationFirstPartyTransport",
    "DeviceAttestationSessionVault",
  ])("requires installed %s", async (absent) => {
    const { createNativeFirstPartyClient } = await load("android", absent);
    expect(() => createNativeFirstPartyClient(android)).toThrow(
      expect.objectContaining({ code: "native_unavailable" }),
    );
  });
  it.each([
    config,
    { ...android, environment: "development" as const },
    { ...android, android: { ...android.android, cloudProjectNumber: "" } },
  ])("rejects absent or unsupported Android configuration", async (input) => {
    const { createNativeFirstPartyClient } = await load("android");
    expect(() => createNativeFirstPartyClient(input)).toThrow(
      expect.objectContaining({ code: "invalid_configuration" }),
    );
  });
  it("does not require the iOS-only bridge", async () => {
    const { createNativeFirstPartyClient } = await load(
      "android",
      "DeviceAttestationAppAttest",
    );
    expect(() => createNativeFirstPartyClient(android)).not.toThrow();
  });
});

it.each([
  "DeviceAttestationAndroidIntegrity",
  "DeviceAttestationAndroidVaultRecovery",
])("iOS does not require the Android-only %s bridge", async (absent) => {
  const { createNativeFirstPartyClient } = await load("ios", absent);
  expect(() => createNativeFirstPartyClient(config)).not.toThrow();
});

describe("explicit development selection", () => {
  const developmentConfig = {
    ...config,
    environment: "development" as const,
    provider: "development" as const,
  };
  it("does not require App Attest when explicitly opted in", async () => {
    const { createNativeFirstPartyClient } = await load(
      "ios",
      "DeviceAttestationAppAttest",
    );
    expect(() => createNativeFirstPartyClient(developmentConfig)).not.toThrow();
  });
  it.each(["ios", "android"])(
    "uses shared modules on %s without hardware attestation",
    async (os) => {
      const f = nativeTestModules();
      const { createNativeFirstPartyClient } = await load(
        os,
        "DeviceAttestationAppAttest",
        f.modules,
      );
      const sdk = createNativeFirstPartyClient(developmentConfig);
      expect(await sdk.accounts.create()).toHaveProperty("slotId");
      expect("importIOSKeys" in sdk.accounts).toBe(false);
    },
  );
  it.each(["ios", "android"])(
    "rejects production development configuration on %s",
    async (os) => {
      const { createNativeFirstPartyClient } = await load(os);
      expect(() =>
        createNativeFirstPartyClient({
          ...developmentConfig,
          environment: "production",
        }),
      ).toThrow(expect.objectContaining({ code: "invalid_configuration" }));
    },
  );
  it.each([
    ["http://eventyr.localhost:3000/api/auth", false, false],
    ["http://eventyr.localhost:3000/api/auth", true, true],
    ["http://remote.example/api/auth", true, false],
    ["https://remote.example/api/auth", false, true],
  ] as const)(
    "keeps the transport opt-in for %s (%s)",
    async (issuer, allowInsecureLoopback, allowed) => {
      const { createNativeFirstPartyClient } = await load("ios");
      const create = () =>
        createNativeFirstPartyClient({
          ...developmentConfig,
          issuer,
          allowInsecureLoopback,
        });
      if (allowed) expect(create).not.toThrow();
      else
        expect(create).toThrow(
          expect.objectContaining({ code: "invalid_configuration" }),
        );
    },
  );
});

function nativeTestModules() {
  const vaults = new Map<string, ReturnType<typeof createMemorySessionVault>>();
  const nativeVault = new Proxy({} as SessionVaultNative, {
    get(_target, name: keyof SessionVaultNative) {
      return (...args: unknown[]) => {
        const key = JSON.stringify(args.slice(0, 2));
        if (!vaults.has(key)) vaults.set(key, createMemorySessionVault());
        const source = vaults.get(key)!.native;
        return Reflect.apply(source[name], source, args) as unknown;
      };
    },
  });
  const hardware = {
    getOrCreateKey: vi.fn(() =>
      Promise.reject(
        Object.assign(new Error("private details"), {
          code: "app_attest_unavailable",
        }),
      ),
    ),
  };
  return {
    hardware,
    modules: {
      DeviceAttestationSessionVault: nativeVault,
      DeviceAttestationFirstPartyTransport: {
        prepareDpop: () =>
          Promise.resolve(randomBytes(32).toString("base64url")),
        randomToken: () =>
          Promise.resolve(randomBytes(32).toString("base64url")),
      },
      DeviceAttestationAppAttest: hardware,
    },
  };
}
it("never falls back after hardware failure and keeps catalogs separate even with the same storageNamespace", async () => {
  const f = nativeTestModules();
  const { createNativeFirstPartyClient } = await load(
    "ios",
    undefined,
    f.modules,
  );
  const settings = {
    ...config,
    environment: "development" as const,
    storageNamespace: "same",
  };
  const hardware = createNativeFirstPartyClient(settings);
  const development = createNativeFirstPartyClient({
    ...settings,
    provider: "development",
  });
  const account = await hardware.accounts.create();
  expect(await development.accounts.list()).toEqual([]);
  await expect(hardware.start(account.slotId)).rejects.toMatchObject({
    code: "app_attest_unavailable",
  });
  expect(f.hardware.getOrCreateKey).toHaveBeenCalledOnce();
  const developmentAccount = await development.accounts.create();
  expect(developmentAccount.slotId).not.toBe(account.slotId);
  expect(await hardware.accounts.list()).toHaveLength(1);
  expect(await development.accounts.list()).toHaveLength(1);
  expect("importIOSKeys" in development.accounts).toBe(false);
});
