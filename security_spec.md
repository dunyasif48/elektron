# Security Specification — Elektron.az

## 1. Data Invariants
1. **Strict Ownership & Identity Integrity**: A user can only create or modify their own `/users/{userId}` document (`userId == request.auth.uid`), `/listings/{listingId}` where `ownerId == request.auth.uid`, `/favorites/{favoriteId}` where `userId == request.auth.uid`, and `/reports/{reportId}` where `reporterId == request.auth.uid`.
2. **No Self-Privilege Escalation**: Regular users cannot set `role: "admin"`, modify `isBlocked`, approve their own listings (`status: "approved"`), or set `isVip: true`. Only verified admins (`isAdmin()`) may moderate listings, manage VIP status, block users, or manage categories.
3. **PII Isolation**: Private user profiles (`/users/{userId}`) containing account emails and moderation flags are readable ONLY by the document owner or admins—never by arbitrary signed-in or anonymous users.
4. **Electronics-Only Category Integrity**: Every listing must reference an existing category in `/categories/{categoryId}` and enforce strict length, numeric, and enum bounds.
5. **Temporal Integrity**: `createdAt` must equal `request.time` on creation and remain immutable forever; `updatedAt` must equal `request.time` on every write.
6. **Blocked User Enforcement**: Blocked users (`isUserBlocked()` == true) cannot create or edit listings, favorites, or reports.

## 2. Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Self-Admin Escalation on Create**: `POST /users/{uid}` with `{ role: "admin", isBlocked: false, ... }` by non-admin user.
2. **Self-Unblock / Role Tampering on Update**: `PATCH /users/{uid}` with `{ isBlocked: false }` or `{ role: "admin" }` by the user.
3. **PII Scraping**: `GET /users/{otherUid}` or `LIST /users` by a regular authenticated user.
4. **Listing Owner Spoofing**: `POST /listings/{id}` with `{ ownerId: "victim_uid", ... }` by attacker.
5. **Self-Approval Bypass**: `POST /listings/{id}` with `{ status: "approved", isVip: true }` by regular user.
6. **VIP Injection on Update**: `PATCH /listings/{id}` with `{ isVip: true }` by listing owner.
7. **Shadow Field Injection**: `POST /listings/{id}` with `{ ..., verifiedBadge: true }` extra field.
8. **Orphan Category / Non-Existent Category**: `POST /listings/{id}` with `{ categoryId: "real-estate-cars" }`.
9. **Resource Exhaustion / ID Poisoning**: `POST /listings/{2000_char_id}` or `title` > 120 chars.
10. **Unauthenticated Listing Read of Pending/Rejected**: `GET /listings/{pendingId}` by non-owner, non-admin user.
11. **Timestamp Forgery**: `POST /listings/{id}` with `createdAt: "2020-01-01T00:00:00Z"`.
12. **Favorite / Report Spoofing**: `POST /favorites/{id}` with `{ userId: "other_uid", listingId: "missing" }`.
