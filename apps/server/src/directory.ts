import {
  identityId,
  type IdentityDatabaseAdapter,
} from "@nightmoss-identity/identity-core";
import type {
  IdentityAccountDirectory,
  IdentitySecondFactor,
} from "@nightmoss-identity/identity-oidc";
import {
  createTotpService,
  IdentityServiceError,
  type IdentityService,
} from "@nightmoss-identity/identity-services";
import {
  TokenValidationError,
  type AccessTokenPrincipal,
  type AccessTokenValidator,
} from "@nightmoss-identity/token-validation";

export const accountDirectory = (
  service: IdentityService,
): IdentityAccountDirectory => ({
  async authenticatePassword(login, password) {
    try {
      const principal = await service.authenticatePassword({ login, password });
      return {
        id: principal.subject,
        login: principal.login,
        displayName: principal.displayName,
        status: "active",
        authenticationVersion: principal.authenticationVersion,
      };
    } catch (error) {
      if (
        error instanceof IdentityServiceError &&
        error.code === "invalid_credentials"
      ) {
        return null;
      }
      throw error;
    }
  },

  async findAccountById(id) {
    try {
      const principal = await service.findAccountById(identityId<"user">(id));
      return principal === null
        ? null
        : {
            id: principal.subject,
            login: principal.login,
            displayName: principal.displayName,
            status: "active",
            authenticationVersion: principal.authenticationVersion,
          };
    } catch (error) {
      if (error instanceof TypeError) return null;
      throw error;
    }
  },
});

/**
 * Second factor for password logins. Authenticator secrets are encrypted with
 * a key derived from the Identity secret file, which is not in the database.
 */
export const secondFactor = (
  database: IdentityDatabaseAdapter,
  encryptionKey: Buffer,
): IdentitySecondFactor => {
  const totp = createTotpService(database, {
    encryptionKey,
    issuerName: "Nightmoss",
  });
  const user = (id: string) => identityId<"user">(id);
  return {
    isEnrolled: (accountId) => totp.isEnrolled(user(accountId)),
    beginEnrollment: (accountId, login, version) =>
      totp.beginEnrollment(user(accountId), login, version),
    resumeEnrollment: (accountId, login, enrollment, version) =>
      totp.resumeEnrollment(user(accountId), login, enrollment, version),
    confirmEnrollment: (accountId, enrollment, code, version) =>
      totp.confirmEnrollment(user(accountId), enrollment, code, version),
    verify: (accountId, code) => totp.verify(user(accountId), code),
  };
};

/**
 * Rejects access tokens whose account has since been disabled, deleted or had
 * its credentials changed. Signature and expiry alone would keep such a token
 * usable until it expires.
 */
export const createLiveAccountAccessTokenValidator = (
  accessTokens: AccessTokenValidator,
  accounts: Pick<IdentityService, "findAccountById">,
): AccessTokenValidator => {
  const requireLiveAccount = async (
    principal: AccessTokenPrincipal,
  ): Promise<AccessTokenPrincipal> => {
    const account = await accounts.findAccountById(principal.subject);
    if (
      account === null ||
      (principal.subject.startsWith("svc_") && principal.authenticationVersion === undefined) ||
      (principal.authenticationVersion !== undefined &&
        principal.authenticationVersion !== account.authenticationVersion)
    )
      throw new TokenValidationError(
        "invalid_access_token",
        "The access token is invalid",
      );
    return principal;
  };
  return Object.freeze({
    validate: async (token: string) =>
      requireLiveAccount(await accessTokens.validate(token)),
    validateBearer: async (authorizationHeader: string | undefined) =>
      requireLiveAccount(await accessTokens.validateBearer(authorizationHeader)),
  });
};

