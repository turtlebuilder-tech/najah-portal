# Security Specification & TDD Plan — NAJAH Portal Firestore

## 1. Data Invariants
- Every document in `workspaces/{workspaceId}` and its subcollections (`invites`, `members`, `modules`, `credentials`) MUST belong to a valid `workspaceId` (`^[a-zA-Z0-9_\\-]+$`, max 128 chars).
- No document write may succeed unless `request.auth != null && request.auth.token.email_verified == true`.
- Workspace access is restricted to verified admins (`sakeershafeeq69@gmail.com` or `admins/{uid}`), workspace `ownerUid`/`ownerEmail`, or explicitly registered `workspaces/{workspaceId}/members/{uid}` (or claimed via an Admin-issued `invites/{inviteId}` matching the caller's verified email).
- `/workspaceStatus/{workspaceId}` exposes zero PII (`workspaceId`, `initialized`, `createdAt` only) so non-owners can detect an already-claimed workspace without probing protected workspace PII.
- Passwords are NEVER stored in plaintext in `modules/*` or `credentials/*`; `credentials/{accountId}` only accepts bounded `passwordHash` strings (`<= 256` chars) and integer `passwordVersion`.
- All timestamps (`createdAt`, `updatedAt`) MUST equal `request.time` (server timestamp).

## 2. Adversarial Payloads ("Dirty Dozen")
1. Unauthenticated write to `/workspaces/najah_9th_batch/modules/students` -> DENIED.
2. Unverified email (`email_verified: false`) pretending to match admin email -> DENIED.
3. Invalid document ID containing path traversal or oversized `> 128` chars -> DENIED.
4. Non-member signed-in user attempting `get` or `list` on `/workspaces/najah_9th_batch/credentials` -> DENIED.
5. Non-admin member attempting to write `/admins/{uid}` to escalate privileges -> DENIED.
6. Non-admin member attempting to change `ownerUid` or `ownerEmail` on `/workspaces/najah_9th_batch` -> DENIED.
7. Shadow update injecting unallowlisted key (`isVerified: true`) into `/modules/{moduleKey}` -> DENIED.
8. Type poisoning writing string instead of integer for `version` or `passwordVersion` -> DENIED.
9. Oversized payload (`moduleKey.size() > 64` or `passwordHash.size() > 256`) -> DENIED.
10. Client-forged `updatedAt` timestamp not equal to `request.time` -> DENIED.
11. Mutating immutable `workspaceId` or `accountId` during update -> DENIED.
12. Blanket `list` query on `/workspaces` or `/credentials` by non-member/non-owner -> DENIED.
