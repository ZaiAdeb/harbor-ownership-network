;; harbor-ownership-network
;; ========================================
;; ERROR CODES REGISTRY
;; ========================================
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_NAME (err u403))
(define-constant ERR_INVALID_WEIGHT (err u404))
(define-constant ERR_ACCESS_DENIED (err u405))
(define-constant ERR_INVALID_ZONE (err u406))
(define-constant ERR_OPERATION_BLOCKED (err u407))
(define-constant ERR_NO_PERMISSION (err u408))
(define-constant ERR_INVALID_CODE (err u409))
(define-constant ERR_INVALID_PRINCIPAL (err u410))
(define-constant ERR_ALREADY_TRACKED (err u411))
(define-constant ERR_NOT_TRACKED (err u412))

;; ========================================
;; AUTHORITY CONFIGURATION
;; ========================================
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; ========================================
;; COUNTER VARIABLES
;; ========================================
(define-data-var record-counter uint u0)

;; ========================================
;; CORE DATA REGISTRIES
;; ========================================

;; Orbital records catalog
(define-map orbital-records
  { record-identifier: uint }
  {
    record-name: (string-ascii 64),
    owner-principal: principal,
    weight-metric: uint,
    genesis-block: uint,
    zone-identifier: (string-ascii 32),
    description-text: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Permission authorization map
(define-map permission-ledger
  { record-identifier: uint, authorized-principal: principal }
  { 
    is-authorized: bool,
    authorizer-principal: principal,
    authorization-block: uint
  }
)

;; Owner tracking registry
(define-map owner-tracking-ledger
  { owner-principal: principal, record-identifier: uint }
  {
    tracking-initiated: uint,
    tracking-modified: uint
  }
)


;; ========================================
;; ENTRY MODIFICATION OPERATIONS
;; ========================================

;; Update record information fields
(define-public (modify-record-details (record-id uint) (updated-name (string-ascii 64)) (updated-weight uint) 
                                    (updated-zone (string-ascii 32)) (updated-description (string-ascii 128)) 
                                    (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-info (unwrap! (map-get? orbital-records { record-identifier: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Validate ownership and input parameters
    (asserts! (does-record-exist? record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal record-info) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len updated-name) u0) ERR_INVALID_NAME)
    (asserts! (< (len updated-name) u65) ERR_INVALID_NAME)
    (asserts! (> (len updated-description) u0) ERR_INVALID_NAME)
    (asserts! (< (len updated-description) u129) ERR_INVALID_NAME)
    (asserts! (> updated-weight u0) ERR_INVALID_WEIGHT)
    (asserts! (< updated-weight u1000000000) ERR_INVALID_WEIGHT)
    (asserts! (> (len updated-zone) u0) ERR_INVALID_ZONE)
    (asserts! (< (len updated-zone) u33) ERR_INVALID_ZONE)
    (asserts! (are-tags-valid? updated-tags) ERR_INVALID_NAME)

    ;; Apply updates to record
    (map-set orbital-records
      { record-identifier: record-id }
      (merge record-info { 
        record-name: updated-name, 
        weight-metric: updated-weight, 
        zone-identifier: updated-zone, 
        description-text: updated-description, 
        tag-collection: updated-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; CUSTODIAN TRANSFER OPERATIONS
;; ========================================

;; Transfer ownership to new entity
(define-public (transfer-ownership (record-id uint) (new-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? orbital-records { record-identifier: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Validate ownership and successor
    (asserts! (does-record-exist? record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner? record-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_CODE)
    (asserts! (is-valid-principal? new-owner) ERR_INVALID_PRINCIPAL)

    ;; Update owner address
    (map-set orbital-records
      { record-identifier: record-id }
      (merge record-info { owner-principal: new-owner })
    )

    ;; Establish successor permission
    (map-set permission-ledger
      { record-identifier: record-id, authorized-principal: new-owner }
      {
        is-authorized: true,
        authorizer-principal: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; CLEARANCE MANAGEMENT
;; ========================================

;; Remove entity permission from record
(define-public (revoke-permission (record-id uint) (principal-addr principal))
  (let
    (
      (record-info (unwrap! (map-get? orbital-records { record-identifier: record-id }) ERR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? permission-ledger { record-identifier: record-id, authorized-principal: principal-addr }) ERR_ACCESS_DENIED))
    )
    ;; Verify record and owner permissions
    (asserts! (does-record-exist? record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner? record-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq principal-addr tx-sender)) ERR_INVALID_CODE)

    ;; Remove permission authorization
    (map-delete permission-ledger { record-identifier: record-id, authorized-principal: principal-addr })
    ;; Clean up tracking if active
    (if (is-being-tracked? record-id principal-addr)
      (map-delete owner-tracking-ledger { owner-principal: principal-addr, record-identifier: record-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION OPERATIONS
;; ========================================

;; Validate record data integrity
(define-public (validate-record-integrity (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? orbital-records { record-identifier: record-id }) ERR_RECORD_NOT_FOUND))
      (owner-permission (map-get? permission-ledger { record-identifier: record-id, authorized-principal: (get owner-principal record-info) }))
    )
    ;; Validate record and owner authorization
    (asserts! (does-record-exist? record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner? record-id tx-sender) ERR_ACCESS_DENIED)

    ;; Execute integrity validation checks
    (asserts! (is-some owner-permission) ERR_NO_PERMISSION)
    (asserts! (and (> (len (get record-name record-info)) u0) (< (len (get record-name record-info)) u65)) ERR_INVALID_NAME)
    (asserts! (and (> (len (get description-text record-info)) u0) (< (len (get description-text record-info)) u129)) ERR_INVALID_NAME)
    (asserts! (and (> (get weight-metric record-info) u0) (< (get weight-metric record-info) u1000000000)) ERR_INVALID_WEIGHT)
    (asserts! (and (> (len (get zone-identifier record-info)) u0) (< (len (get zone-identifier record-info)) u33)) ERR_INVALID_ZONE)
    (asserts! (are-tags-valid? (get tag-collection record-info)) ERR_INVALID_NAME)

    (ok true)
  )
)

;; ========================================
;; ADVANCED SECURITY PROTOCOLS
;; ========================================

;; Execute multi-layer security validation
(define-public (run-security-validation (record-id uint) (verification-code uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (record-info (unwrap! (map-get? orbital-records { record-identifier: record-id }) ERR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? permission-ledger { record-identifier: record-id, authorized-principal: tx-sender }) ERR_NO_PERMISSION))
      (hash-result (+ record-id block-height (get weight-metric record-info)))
    )
    ;; Security validation sequence
    (asserts! (does-record-exist? record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-permission? record-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len operation-descriptor) u0) ERR_INVALID_NAME)
    (asserts! (< (len operation-descriptor) u33) ERR_INVALID_NAME)
    (asserts! (> verification-code u0) ERR_INVALID_CODE)

    ;; Multi-layer authentication protocol
    (asserts! (is-eq (mod hash-result u1000) (mod verification-code u1000)) ERR_INVALID_CODE)

    ;; Update permission timestamp
    (map-set permission-ledger
      { record-identifier: record-id, authorized-principal: tx-sender }
      (merge permission-info { authorization-block: block-height })
    )

    (ok hash-result)
  )
)

;; Create audit trail record
(define-public (log-audit-event (record-id uint) (event-category (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (record-info (unwrap! (map-get? orbital-records { record-identifier: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Validate record and permission
    (asserts! (does-record-exist? record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-permission? record-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len event-category) u0) ERR_INVALID_NAME)
    (asserts! (< (len event-category) u33) ERR_INVALID_NAME)
    (asserts! (> (len event-description) u0) ERR_INVALID_NAME)
    (asserts! (< (len event-description) u97) ERR_INVALID_NAME)

    ;; Update permission with audit timestamp
    (map-set permission-ledger
      { record-identifier: record-id, authorized-principal: tx-sender }
      { 
        is-authorized: true,
        authorizer-principal: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; EMERGENCY OVERRIDE OPERATIONS
;; ========================================

;; Execute emergency owner override
(define-public (execute-emergency-override (record-id uint) (new-owner principal) (override-reason (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? orbital-records { record-identifier: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Validate administrator authority and parameters
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERR_ACCESS_DENIED)
    (asserts! (does-record-exist? record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-valid-principal? new-owner) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len override-reason) u0) ERR_INVALID_NAME)
    (asserts! (< (len override-reason) u65) ERR_INVALID_NAME)
    (asserts! (not (is-eq new-owner (get owner-principal record-info))) ERR_INVALID_CODE)

    ;; Execute emergency override
    (map-set orbital-records
      { record-identifier: record-id }
      (merge record-info { owner-principal: new-owner })
    )

    ;; Grant successor permission
    (map-set permission-ledger
      { record-identifier: record-id, authorized-principal: new-owner }
      {
        is-authorized: true,
        authorizer-principal: SYSTEM_ADMINISTRATOR,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; HELPER UTILITIES
;; ========================================

;; Retrieve record weight value
(define-private (fetch-record-weight (record-id uint))
  (default-to u0 
    (get weight-metric 
      (map-get? orbital-records { record-identifier: record-id })
    )
  )
)

;; ========================================
;; VERIFICATION UTILITIES
;; ========================================

;; Validate principal address is not null
(define-private (is-valid-principal? (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Check if record exists in system
(define-private (does-record-exist? (record-id uint))
  (is-some (map-get? orbital-records { record-identifier: record-id }))
)

;; Verify entity is record owner
(define-private (is-record-owner? (record-id uint) (principal-addr principal))
  (match (map-get? orbital-records { record-identifier: record-id })
    record-info (is-eq (get owner-principal record-info) principal-addr)
    false
  )
)

;; Check if entity holds permission for record
(define-private (has-permission? (record-id uint) (principal-addr principal))
  (match (map-get? permission-ledger { record-identifier: record-id, authorized-principal: principal-addr })
    permission-info (get is-authorized permission-info)
    false
  )
)

;; Check if record is being tracked by owner
(define-private (is-being-tracked? (record-id uint) (owner-addr principal))
  (is-some (map-get? owner-tracking-ledger { owner-principal: owner-addr, record-identifier: record-id }))
)

;; ========================================
;; CLASSIFICATION VALIDATION
;; ========================================

;; Validate entire classification array
(define-private (are-tags-valid? (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-single-tag-valid? tag-list)) (len tag-list))
  )
)

;; Validate single classification tag format
(define-private (is-single-tag-valid? (single-tag (string-ascii 32)))
  (and 
    (> (len single-tag) u0)
    (< (len single-tag) u33)
  )
)

;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

;; Query permission status
(define-read-only (check-permission-status (record-id uint) (principal-addr principal))
  (ok (has-permission? record-id principal-addr))
)

;; ========================================
;; ENTRY CREATION OPERATIONS
;; ========================================

;; Create new orbital record in archive
(define-public (register-orbital-record (name (string-ascii 64)) (weight uint) (zone (string-ascii 32)) 
                                       (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    ;; Input validation sequence
    (asserts! (> (len name) u0) ERR_INVALID_NAME)
    (asserts! (< (len name) u65) ERR_INVALID_NAME)
    (asserts! (> (len description) u0) ERR_INVALID_NAME)
    (asserts! (< (len description) u129) ERR_INVALID_NAME)
    (asserts! (> weight u0) ERR_INVALID_WEIGHT)
    (asserts! (< weight u1000000000) ERR_INVALID_WEIGHT)
    (asserts! (> (len zone) u0) ERR_INVALID_ZONE)
    (asserts! (< (len zone) u33) ERR_INVALID_ZONE)
    (asserts! (are-tags-valid? tags) ERR_INVALID_NAME)

    ;; Insert record into orbital catalog
    (map-insert orbital-records
      { record-identifier: new-record-id }
      {
        record-name: name,
        owner-principal: tx-sender,
        weight-metric: weight,
        genesis-block: block-height,
        zone-identifier: zone,
        description-text: description,
        tag-collection: tags
      }
    )

    ;; Establish initial permission for creator
    (map-insert permission-ledger
      { record-identifier: new-record-id, authorized-principal: tx-sender }
      { 
        is-authorized: true,
        authorizer-principal: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)


