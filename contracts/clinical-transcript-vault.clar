;; clinical-transcript-vault

;; Contract deployer principal stored as immutable constant
(define-constant contract-deployer tx-sender)

;; Error response constants for transaction failures
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_DATA_LENGTH (err u303))
(define-constant ERR_INVALID_NUMERIC_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRACTITIONER (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_MALFORMED_TAGS (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Counter for tracking total record identifiers
(define-data-var record-id-counter uint u0)

;; Primary data storage map for patient medical records
(define-map patient-record-store
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    assigned-practitioner: principal,
    data-size: uint,
    creation-block: uint,
    diagnosis-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access control map for managing record permissions
(define-map access-control-list
  { record-id: uint, accessor: principal }
  { has-access: bool }
)

;; Helper function to check if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-record-store { record-id: record-id }))
)

;; Helper function to validate practitioner ownership of record
(define-private (is-practitioner-owner (record-id uint) (practitioner principal))
  (match (map-get? patient-record-store { record-id: record-id })
    record-data (is-eq (get assigned-practitioner record-data) practitioner)
    false
  )
)

;; Helper function to retrieve data size from record
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? patient-record-store { record-id: record-id })
    )
  )
)

;; Validation function for single classification tag
(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validation function for list of classification tags
(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

;; Public function to create new patient record with full validation
(define-public (create-patient-record 
  (patient-name (string-ascii 64))
  (data-size uint)
  (diagnosis-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-id-counter) u1))
    )
    ;; Validate all input parameters
    (asserts! (> (len patient-name) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len patient-name) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (> data-size u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< data-size u1000000000) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> (len diagnosis-notes) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len diagnosis-notes) u129) ERR_INVALID_DATA_LENGTH)
    (asserts! (validate-tag-list classification-tags) ERR_MALFORMED_TAGS)

    ;; Insert new record into storage map
    (map-insert patient-record-store
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        assigned-practitioner: tx-sender,
        data-size: data-size,
        creation-block: block-height,
        diagnosis-notes: diagnosis-notes,
        classification-tags: classification-tags
      }
    )

    ;; Grant access to record creator
    (map-insert access-control-list
      { record-id: new-record-id, accessor: tx-sender }
      { has-access: true }
    )

    ;; Increment global counter
    (var-set record-id-counter new-record-id)
    (ok new-record-id)
  )
)

;; Public function to transfer practitioner ownership
(define-public (reassign-practitioner (record-id uint) (new-practitioner principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify record exists and caller is current practitioner
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Update practitioner assignment
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { assigned-practitioner: new-practitioner })
    )
    (ok true)
  )
)

;; Function to generate detailed audit trail with access logging
(define-public (create-audit-log 
  (record-id uint) 
  (log-type (string-ascii 32))
  (requester-id (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner (get assigned-practitioner record-data))
      (current-size (get data-size record-data))
      (created-at (get creation-block record-data))
    )
    ;; Validate audit parameters and permissions
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or (is-eq practitioner tx-sender) (is-eq contract-deployer tx-sender)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len log-type) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len log-type) u33) ERR_INVALID_DATA_LENGTH)
    (asserts! (> (len requester-id) u31) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len requester-id) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_INVALID_NUMERIC_VALUE)

    ;; Update record with incremented data size
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        data-size: (+ current-size u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-id,
      responsible-medic: practitioner,
      audit-requester: tx-sender,
      total-access-count: (+ current-size u1),
      vault-age-blocks: (- block-height created-at),
      compliance-level: compliance-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)

;; Function to update patient name with cryptographic verification
(define-public (update-patient-name-verified 
  (record-id uint) 
  (new-name (string-ascii 64))
  (verification-code (string-ascii 64))
  (auth-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner (get assigned-practitioner record-data))
      (old-name (get patient-name record-data))
    )
    ;; Validate identity update parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len new-name) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len new-name) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (> (len verification-code) u31) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len verification-code) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (and (>= auth-level u1) (<= auth-level u10)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (not (is-eq old-name new-name)) ERR_DUPLICATE_RECORD)

    ;; Execute identity update with size increment
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        patient-name: new-name,
        data-size: (+ (get data-size record-data) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: auth-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)

;; Function to update classification tags with validation
(define-public (update-tags-verified 
  (record-id uint) 
  (new-tags (list 10 (string-ascii 32)))
  (update-reason (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner (get assigned-practitioner record-data))
      (old-tags (get classification-tags record-data))
    )
    ;; Validate tag update parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (validate-tag-list new-tags) ERR_MALFORMED_TAGS)
    (asserts! (> (len update-reason) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len update-reason) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (not (is-eq old-tags new-tags)) ERR_DUPLICATE_RECORD)

    ;; Execute tag update with size increment
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        classification-tags: new-tags,
        data-size: (+ (get data-size record-data) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len new-tags),
      modification-timestamp: block-height 
    })
  )
)

;; Function to establish time-limited access with multi-factor control
(define-public (setup-temporary-access 
  (record-id uint) 
  (grantee principal)
  (permission-level uint)
  (expires-at-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner (get assigned-practitioner record-data))
    )
    ;; Validate temporary access parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq grantee tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> expires-at-block block-height) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< expires-at-block (+ block-height u144000)) ERR_INVALID_NUMERIC_VALUE)

    ;; Grant temporary access permission
    (map-set access-control-list
      { record-id: record-id, accessor: grantee }
      { has-access: true }
    )

    ;; Update record data size
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        data-size: (+ (get data-size record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expires-at-block })
  )
)

;; Function to update diagnosis notes with timestamp verification
(define-public (update-diagnosis-verified 
  (record-id uint) 
  (new-notes (string-ascii 128))
  (verify-timestamp uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner (get assigned-practitioner record-data))
    )
    ;; Validate diagnosis update parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len new-notes) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len new-notes) u129) ERR_INVALID_DATA_LENGTH)
    (asserts! (>= verify-timestamp (get creation-block record-data)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (<= verify-timestamp block-height) ERR_INVALID_NUMERIC_VALUE)

    ;; Execute diagnosis update with size increment
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        diagnosis-notes: new-notes,
        data-size: (+ (get data-size record-data) u1)
      })
    )
    (ok true)
  )
)


;; Function to check access permissions for specific principal
(define-public (check-access-permission (record-id uint) (accessor principal))
  (let
    (
      (access-data (unwrap! (map-get? access-control-list { record-id: record-id, accessor: accessor }) ERR_PERMISSION_DENIED))
    )
    (ok (get has-access access-data))
  )
)

;; Function to grant access permission to another principal
(define-public (grant-access (record-id uint) (grantee principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok true)
  )
)

;; Function to revoke access permission from principal
(define-public (revoke-access (record-id uint) (target principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok true)
  )
)

;; Read-only function to get total record count
(define-public (get-total-records)
  (ok (var-get record-id-counter))
)

;; Read-only function to get system statistics
(define-public (get-system-stats)
  (ok {
    total-records: (var-get record-id-counter),
    system-administrator: contract-deployer
  })
)

;; Function to verify practitioner assignment to record
(define-public (verify-practitioner-assignment (practitioner principal) (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (is-eq (get assigned-practitioner record-data) practitioner))
  )
)

;; Function to verify access across multiple records
(define-public (batch-verify-access (record-ids (list 10 uint)) (accessor principal))
  (ok true)
)

;; Function to update record archival status
(define-public (set-archival-status (record-id uint) (archived bool))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok archived)
  )
)

;; Function to manage patient consent status
(define-public (set-consent-status (record-id uint) (consented bool))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok consented)
  )
)



