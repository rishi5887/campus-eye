/**
 * Campus Eye — Firestore Rules Verification Spec (Dirty Dozen Adversarial Matrix)
 * Documents the 12 adversarial payloads tested against DRAFT_firestore.rules & firestore.rules.
 */

export interface AdversarialTestCase {
  id: number;
  name: string;
  collectionPath: string;
  operation: 'create' | 'update' | 'get' | 'delete';
  expected: 'PERMISSION_DENIED';
  rationale: string;
}

export const DIRTY_DOZEN_TESTS: AdversarialTestCase[] = [
  {
    id: 1,
    name: 'Student Self-Resolution',
    collectionPath: 'reports/rep-001',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    rationale: 'Non-admin cannot change status or afterPhotoUrl; update branch allows only feedbackRating/feedbackComment after resolution.',
  },
  {
    id: 2,
    name: 'Admin Resolution Without After Photo',
    collectionPath: 'reports/rep-001',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    rationale: 'isValidReport() mandates valid afterPhotoUrl (size >= 10) and resolutionDescription (size >= 5) whenever status == resolved.',
  },
  {
    id: 3,
    name: 'Shadow Field Injection',
    collectionPath: 'reports/rep-002',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'data.keys().hasOnly(...) rejects any undeclared ghost field such as isVerified.',
  },
  {
    id: 4,
    name: 'Identity Spoofing on Create',
    collectionPath: 'reports/rep-003',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'Non-admin create enforces incoming().reporterUid == request.auth.uid.',
  },
  {
    id: 5,
    name: 'Immutable Field Tampering',
    collectionPath: 'reports/rep-001',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    rationale: 'beforePhotoUrl, reportCode, reporterUid, visibility, and createdAt are strictly immutable.',
  },
  {
    id: 6,
    name: 'Self-Assigned Admin Role',
    collectionPath: 'users/student-uid-1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'Owner profile creation restricts role to student or faculty only.',
  },
  {
    id: 7,
    name: 'Role Privilege Escalation on Update',
    collectionPath: 'users/student-uid-1',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    rationale: 'Owner update enforces incoming().role == existing().role and affectedKeys().hasOnly([displayName, department, campusId, updatedAt]).',
  },
  {
    id: 8,
    name: 'Cross-User PII Read',
    collectionPath: 'users/student-uid-2',
    operation: 'get',
    expected: 'PERMISSION_DENIED',
    rationale: 'users/{userId} restricts get strictly to isOwner(userId) || isAdmin().',
  },
  {
    id: 9,
    name: 'Unverified Admin Email Spoof',
    collectionPath: 'reports/rep-001',
    operation: 'delete',
    expected: 'PERMISSION_DENIED',
    rationale: 'isBootstrapAdmin() and isAdmin() require request.auth.token.email_verified == true.',
  },
  {
    id: 10,
    name: 'Premature Feedback Submission',
    collectionPath: 'reports/rep-004',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    rationale: 'Feedback update branch requires existing().status == resolved and existing().feedbackRating == 0.',
  },
  {
    id: 11,
    name: 'Oversized ID / Resource Poisoning',
    collectionPath: 'reports/' + 'a'.repeat(160),
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'isValidId(reportId) enforces <= 128 chars and ^[a-zA-Z0-9_\\-]+$ regex.',
  },
  {
    id: 12,
    name: 'Orphaned Notification Spoof',
    collectionPath: 'users/student-uid-2/notifications/notif-1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'Notification creation requires isAdmin() and exists(/databases/$(database)/documents/reports/$(incoming().reportId)).',
  },
];
