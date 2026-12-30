# Campus Eye — Firestore Security Specification

## 1. Data Invariants
1. **Before/After Photo Integrity**: Normal users can only create reports with `status == 'reported'`, empty `afterPhotoUrl`, empty `assignedStaff`, and empty `resolutionDescription`.
2. **Resolution Gate**: No report—even by an administrator—can be saved with `status == 'resolved'` unless `afterPhotoUrl` is a valid uploaded or asset image URL (`size >= 10`) and `resolutionDescription` is provided (`size >= 5`).
3. **Immutable Audit Fields**: Once a report is created, `reportCode`, `reporterUid`, `beforePhotoUrl`, `visibility`, and `createdAt` can never be mutated.
4. **Role Escalation Prevention**: Users creating `/users/{userId}` cannot self-assign `role: 'admin'` (only `'student'` or `'faculty'`, except the verified bootstrap administrator) and cannot modify `role` on update.
5. **PII Isolation**: Emails and campus IDs exist exclusively in `/users/{userId}` and `/admins/{adminUid}` (readable only by the owner or an admin). Public `/reports/{reportId}` contains zero PII.
6. **Master Gate Notifications**: Notifications under `/users/{userId}/notifications/{notificationId}` can only be created by verified administrators referencing an existing `/reports/{reportId}` document. Users can only toggle `read` on their own notifications.
7. **Post-Resolution Feedback**: Only the original reporter (`existing().reporterUid == request.auth.uid`) can submit `feedbackRating` (1–5) and `feedbackComment` once `existing().status == 'resolved'` and `existing().feedbackRating == 0`.
8. **Temporal Integrity**: `createdAt` and `updatedAt` must equal `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads (All Must Fail with PERMISSION_DENIED)
1. **Student Self-Resolution**: Student updates their own report with `status: 'resolved'` and an `afterPhotoUrl`.
2. **Admin Resolution Without After Photo**: Admin updates a report to `status: 'resolved'` while `afterPhotoUrl: ""`.
3. **Shadow Field Injection**: Student creates a report containing an undeclared ghost key `{ isVerified: true }`.
4. **Identity Spoofing on Create**: Student A creates a report setting `reporterUid` to Student B's UID.
5. **Immutable Field Tampering**: Admin or user tries to overwrite `beforePhotoUrl` or `reportCode` on an existing report.
6. **Self-Assigned Admin Role**: Student creates `/users/{uid}` with `role: 'admin'`.
7. **Role Privilege Escalation on Update**: Student updates `/users/{uid}` changing `role` from `'student'` to `'admin'`.
8. **Cross-User PII Read**: Student A attempts `get` on `/users/{studentB_uid}`.
9. **Unverified Admin Email Spoof**: Unverified account (`email_verified: false`) attempts admin mutation.
10. **Premature Feedback Submission**: Student tries to submit `feedbackRating: 5` on a report whose status is still `'in_progress'`.
11. **Oversized ID / Resource Poisoning**: Client attempts to create `/reports/{200-char-junk-id}` or inject a 5KB string into `title`.
12. **Orphaned Notification Spoof**: Student attempts to create a fake notification under another user's `/users/{otherUid}/notifications/{id}` or referencing a non-existent report.
