export type FirstPartyErrorCode =
  | "cancelled"
  | "operation_failed"
  | "app_attest_unavailable"
  | "key_unavailable"
  | "key_locked"
  | "key_invalid_input"
  | "invalid_configuration"
  | "invalid_state"
  | "invalid_request"
  | "invalid_response"
  | "account_limit_reached"
  | "unsupported_platform"
  | "native_unavailable"
  | "request_failed"
  | "reauthentication_required"
  | "unsupported_step"
  | "registration_recovery_required"
  | "browser_unavailable"
  | "browser_busy"
  | "browser_failed"
  | "vault_invalid_input"
  | "vault_busy"
  | "vault_lost_lease"
  | "vault_corrupt"
  | "vault_locked"
  | "vault_unavailable"
  | "vault_key_lost"
  | "vault_recovery_pending"
  | "vault_recovery_changed"
  | "vault_storage_failed"
  | "vault_policy_mismatch";

export type KeychainFailure = Readonly<{
  operation: "read" | "update" | "add";
  status: number;
}>;

type ErrorDiagnostics = {
  httpStatus?: number | undefined;
  keychainFailure?: KeychainFailure | undefined;
  requestId?: string | undefined;
  retryAt?: number | undefined;
};

/** No original exception, response, capability, or native message is retained. */
export class FirstPartyClientError extends Error {
  override readonly name = "FirstPartyClientError";
  readonly httpStatus: number | undefined;
  readonly keychainFailure: KeychainFailure | undefined;
  readonly requestId: string | undefined;
  readonly retryAt: number | undefined;

  constructor(
    readonly code: FirstPartyErrorCode,
    readonly cleanup?: "complete" | "not-owned" | "uncertain",
    readonly remoteCleanup?: "confirmed" | "unconfirmed",
    { httpStatus, keychainFailure, requestId, retryAt }: ErrorDiagnostics = {},
  ) {
    super(
      code === "app_attest_unavailable"
        ? "App Attest is unavailable on this runtime. For iOS Simulator, explicitly configure the development provider on both client and server."
        : code === "key_unavailable"
          ? "Signing keys are unavailable. For simulated environments, explicitly select the development provider on both client and server."
          : code === "invalid_configuration"
            ? "Check the provider, environment and transport configuration. The development provider requires environment: development; local HTTP requires allowInsecureLoopback."
            : code === "vault_unavailable"
              ? "Session storage is unavailable. Rebuild the app with the SDK native modules and the AsyncStorage peer dependency for development mode."
              : "The authentication operation could not be completed.",
    );
    this.httpStatus = httpStatus;
    this.keychainFailure = keychainFailure;
    this.requestId = requestId;
    this.retryAt = retryAt;
  }
}

const nativeCodes = new Set<FirstPartyErrorCode>([
  "vault_invalid_input",
  "vault_busy",
  "vault_lost_lease",
  "vault_corrupt",
  "vault_locked",
  "vault_unavailable",
  "vault_key_lost",
  "vault_recovery_pending",
  "vault_recovery_changed",
  "vault_storage_failed",
  "vault_policy_mismatch",
]);

export function vaultError(error: unknown): FirstPartyClientError {
  const nativeCode =
    error !== null && typeof error === "object" && "code" in error
      ? error.code
      : undefined;
  const code =
    typeof nativeCode === "string" &&
    nativeCodes.has(nativeCode as FirstPartyErrorCode)
      ? (nativeCode as FirstPartyErrorCode)
      : "vault_storage_failed";
  const keychainFailure = readKeychainFailure(error, code);
  return new FirstPartyClientError(code, undefined, undefined, {
    keychainFailure,
  });
}

function readKeychainFailure(
  error: unknown,
  code: FirstPartyErrorCode,
): KeychainFailure | undefined {
  if (
    (code !== "vault_locked" &&
      code !== "vault_unavailable" &&
      code !== "vault_storage_failed") ||
    !error ||
    typeof error !== "object" ||
    !("domain" in error) ||
    error.domain !== "DeviceAttestation.SessionVault.Keychain" ||
    !("userInfo" in error) ||
    !error.userInfo ||
    typeof error.userInfo !== "object"
  )
    return undefined;
  const info = error.userInfo;
  const operation =
    "keychainOperation" in info ? info.keychainOperation : undefined;
  const status = "keychainStatus" in info ? info.keychainStatus : undefined;
  if (
    (operation === "read" || operation === "update" || operation === "add") &&
    typeof status === "number" &&
    Number.isInteger(status) &&
    status >= -2147483648 &&
    status <= 2147483647 &&
    status !== 0
  )
    return { operation, status };
  return undefined;
}
