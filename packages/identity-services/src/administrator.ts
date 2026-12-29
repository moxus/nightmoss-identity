import {
  isActiveIdentityAdministratorAssignment,
  type ActiveIdentityAdministratorAssignment,
  type IdentityRepositories,
  type UserId,
} from "@nightmoss-identity/identity-core";
import { IdentityServiceError } from "./errors.js";

/** The assignment that makes this active person an administrator, or null. */
export async function activeAdministratorAssignment(
  repositories: IdentityRepositories,
  userId: UserId,
): Promise<ActiveIdentityAdministratorAssignment | null> {
  // One after the other: a MongoDB transaction allows no parallel operations.
  const user = await repositories.users.findById(userId);
  const assignment =
    await repositories.administratorAssignments.findByUserId(userId);
  return user?.kind === "human" &&
    user.status === "active" &&
    isActiveIdentityAdministratorAssignment(assignment)
    ? assignment
    : null;
}

export async function requireAdministrator(
  repositories: IdentityRepositories,
  actorId: UserId,
): Promise<void> {
  if ((await activeAdministratorAssignment(repositories, actorId)) === null)
    throw new IdentityServiceError(
      "forbidden",
      "Identity administrator authority is required",
    );
}
