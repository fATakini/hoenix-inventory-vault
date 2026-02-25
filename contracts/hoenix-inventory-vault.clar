;; hoenix-inventory-vault
;; ========================================
;; CONSTANT DEFINITIONS
;; ========================================
(define-constant SYSTEM_ORCHESTRATOR tx-sender)

;; ========================================
;; ERROR CONSTANTS
;; ========================================
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_INVALID_STRING (err u303))
(define-constant ERR_INVALID_PARAMETERS (err u304))
(define-constant ERR_ACCESS_FORBIDDEN (err u305))
(define-constant ERR_INVALID_REGION (err u306))
(define-constant ERR_BLOCKED_ACTION (err u307))
(define-constant ERR_READ_FORBIDDEN (err u308))
(define-constant ERR_INVALID_AUTHENTICATION (err u309))
(define-constant ERR_INVALID_ADDRESS (err u310))
(define-constant ERR_WATCHLIST_DUPLICATE (err u311))
(define-constant ERR_WATCHLIST_NOT_FOUND (err u312))

;; ========================================
;; GLOBAL VARIABLES
;; ========================================
(define-data-var global-record-index uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

(define-map item-registry
  { item-index: uint }
  {
    item-label: (string-ascii 64),
    item-owner: principal,
    quantity-metric: uint,
    timestamp-created: uint,
    location-tag: (string-ascii 32),
    descriptive-info: (string-ascii 128),
    category-labels: (list 10 (string-ascii 32))
  }
)

(define-map access-control-registry
  { item-index: uint, requester-address: principal }
  { 
    access-granted: bool,
    grantor-address: principal,
    grant-timestamp: uint
  }
)

(define-map observer-registry
  { observer-address: principal, observed-index: uint }
  {
    observation-started: uint,
    observation-modified: uint
  }
)

;; ========================================
;; INTERNAL VALIDATION FUNCTIONS
;; ========================================

(define-private (validate-category-item (item (string-ascii 32)))
  (and 
    (> (len item) u0)
    (< (len item) u33)
  )
)

(define-private (validate-category-collection (collection (list 10 (string-ascii 32))))
  (and
    (> (len collection) u0)
    (<= (len collection) u10)
    (is-eq (len (filter validate-category-item collection)) (len collection))
  )
)

(define-private (record-exists-check (item-index uint))
  (is-some (map-get? item-registry { item-index: item-index }))
)

(define-private (verify-ownership (item-index uint) (address-to-verify principal))
  (match (map-get? item-registry { item-index: item-index })
    data (is-eq (get item-owner data) address-to-verify)
    false
  )
)

(define-private (validate-address-format (target-address principal))
  (not (is-eq target-address 'ST000000000000000000002AMW42H))
)

(define-private (check-access-privilege (item-index uint) (requester-address principal))
  (match (map-get? access-control-registry { item-index: item-index, requester-address: requester-address })
    access-data (get access-granted access-data)
    false
  )
)

(define-private (check-observation-status (item-index uint) (observer-address principal))
  (is-some (map-get? observer-registry { observer-address: observer-address, observed-index: item-index }))
)

;; ========================================
;; READ-ONLY FUNCTIONS
;; ========================================

(define-read-only (retrieve-access-status (item-index uint) (requester-address principal))
  (ok (check-access-privilege item-index requester-address))
)

;; ========================================
;; ITEM REGISTRATION FUNCTIONS
;; ========================================

(define-public (register-new-item (label (string-ascii 64)) (quantity uint) (location (string-ascii 32)) 
                                   (description (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-index (+ (var-get global-record-index) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_STRING)
    (asserts! (< (len label) u65) ERR_INVALID_STRING)
    (asserts! (> (len description) u0) ERR_INVALID_STRING)
    (asserts! (< (len description) u129) ERR_INVALID_STRING)
    (asserts! (> quantity u0) ERR_INVALID_PARAMETERS)
    (asserts! (< quantity u1000000000) ERR_INVALID_PARAMETERS)
    (asserts! (> (len location) u0) ERR_INVALID_REGION)
    (asserts! (< (len location) u33) ERR_INVALID_REGION)
    (asserts! (validate-category-collection categories) ERR_INVALID_STRING)

    (map-insert access-control-registry
      { item-index: next-index, requester-address: tx-sender }
      { 
        access-granted: true,
        grantor-address: tx-sender,
        grant-timestamp: block-height
      }
    )

    (map-insert item-registry
      { item-index: next-index }
      {
        item-label: label,
        item-owner: tx-sender,
        quantity-metric: quantity,
        timestamp-created: block-height,
        location-tag: location,
        descriptive-info: description,
        category-labels: categories
      }
    )

    (var-set global-record-index next-index)
    (ok next-index)
  )
)

;; ========================================
;; ACCESS MANAGEMENT FUNCTIONS
;; ========================================

(define-public (grant-access-privilege (item-index uint) (requester-address principal))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership item-index tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq requester-address tx-sender)) ERR_INVALID_AUTHENTICATION)

    (map-set access-control-registry
      { item-index: item-index, requester-address: requester-address }
      { 
        access-granted: true,
        grantor-address: tx-sender,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access-privilege (item-index uint) (requester-address principal))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-registry { item-index: item-index, requester-address: requester-address }) ERR_ACCESS_FORBIDDEN))
    )
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership item-index tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq requester-address tx-sender)) ERR_INVALID_AUTHENTICATION)

    (map-delete access-control-registry { item-index: item-index, requester-address: requester-address })

    (if (check-observation-status item-index requester-address)
      (map-delete observer-registry { observer-address: requester-address, observed-index: item-index })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP MANAGEMENT FUNCTIONS
;; ========================================

(define-public (transfer-item-ownership (item-index uint) (new-owner-address principal))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership item-index tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq new-owner-address tx-sender)) ERR_INVALID_AUTHENTICATION)
    (asserts! (validate-address-format new-owner-address) ERR_INVALID_ADDRESS)

    (map-set item-registry
      { item-index: item-index }
      (merge item-data { item-owner: new-owner-address })
    )

    (map-set access-control-registry
      { item-index: item-index, requester-address: new-owner-address }
      {
        access-granted: true,
        grantor-address: tx-sender,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; METADATA MODIFICATION FUNCTIONS
;; ========================================

(define-public (modify-item-metadata (item-index uint) (new-label (string-ascii 64)) (new-quantity uint) 
                                      (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                      (new-categories (list 10 (string-ascii 32))))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get item-owner item-data) tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (> (len new-label) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-label) u65) ERR_INVALID_STRING)
    (asserts! (> (len new-description) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-description) u129) ERR_INVALID_STRING)
    (asserts! (> new-quantity u0) ERR_INVALID_PARAMETERS)
    (asserts! (< new-quantity u1000000000) ERR_INVALID_PARAMETERS)
    (asserts! (> (len new-location) u0) ERR_INVALID_REGION)
    (asserts! (< (len new-location) u33) ERR_INVALID_REGION)
    (asserts! (validate-category-collection new-categories) ERR_INVALID_STRING)

    (map-set item-registry
      { item-index: item-index }
      (merge item-data { 
        item-label: new-label, 
        quantity-metric: new-quantity, 
        location-tag: new-location, 
        descriptive-info: new-description, 
        category-labels: new-categories 
      })
    )
    (ok true)
  )
)

;; ========================================
;; AUTHENTICATION PROCEDURES
;; ========================================

(define-public (authenticate-multifactor (item-index uint) (authentication-code uint) (procedure-identifier (string-ascii 32)))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-registry { item-index: item-index, requester-address: tx-sender }) ERR_READ_FORBIDDEN))
      (hash-result (+ item-index block-height (get quantity-metric item-data)))
    )
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (check-access-privilege item-index tx-sender) ERR_READ_FORBIDDEN)
    (asserts! (> (len procedure-identifier) u0) ERR_INVALID_STRING)
    (asserts! (< (len procedure-identifier) u33) ERR_INVALID_STRING)
    (asserts! (> authentication-code u0) ERR_INVALID_AUTHENTICATION)
    (asserts! (is-eq (mod hash-result u1000) (mod authentication-code u1000)) ERR_INVALID_AUTHENTICATION)

    (map-set access-control-registry
      { item-index: item-index, requester-address: tx-sender }
      (merge access-data { grant-timestamp: block-height })
    )

    (ok hash-result)
  )
)

;; ========================================
;; AUDIT LOGGING PROCEDURES
;; ========================================

(define-public (record-interaction-event (item-index uint) (event-type (string-ascii 32)) (event-details (string-ascii 96)))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (check-access-privilege item-index tx-sender) ERR_READ_FORBIDDEN)
    (asserts! (> (len event-type) u0) ERR_INVALID_STRING)
    (asserts! (< (len event-type) u33) ERR_INVALID_STRING)
    (asserts! (> (len event-details) u0) ERR_INVALID_STRING)
    (asserts! (< (len event-details) u97) ERR_INVALID_STRING)

    (map-set access-control-registry
      { item-index: item-index, requester-address: tx-sender }
      { 
        access-granted: true,
        grantor-address: tx-sender,
        grant-timestamp: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION PROCEDURES
;; ========================================

(define-public (verify-item-integrity (item-index uint))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
      (owner-access (map-get? access-control-registry { item-index: item-index, requester-address: (get item-owner item-data) }))
    )
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership item-index tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (is-some owner-access) ERR_READ_FORBIDDEN)
    (asserts! (and (> (len (get item-label item-data)) u0) (< (len (get item-label item-data)) u65)) ERR_INVALID_STRING)
    (asserts! (and (> (get quantity-metric item-data) u0) (< (get quantity-metric item-data) u1000000000)) ERR_INVALID_PARAMETERS)
    (asserts! (and (> (len (get location-tag item-data)) u0) (< (len (get location-tag item-data)) u33)) ERR_INVALID_REGION)
    (asserts! (and (> (len (get descriptive-info item-data)) u0) (< (len (get descriptive-info item-data)) u129)) ERR_INVALID_STRING)
    (asserts! (validate-category-collection (get category-labels item-data)) ERR_INVALID_STRING)

    (ok true)
  )
)

;; ========================================
;; EMERGENCY ADMINISTRATIVE PROCEDURES
;; ========================================

(define-public (execute-admin-override (item-index uint) (target-owner principal) (override-reason (string-ascii 64)))
  (let
    (
      (item-data (unwrap! (map-get? item-registry { item-index: item-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ORCHESTRATOR) ERR_ACCESS_FORBIDDEN)
    (asserts! (record-exists-check item-index) ERR_RECORD_NOT_FOUND)
    (asserts! (validate-address-format target-owner) ERR_INVALID_ADDRESS)
    (asserts! (> (len override-reason) u0) ERR_INVALID_STRING)
    (asserts! (< (len override-reason) u65) ERR_INVALID_STRING)
    (asserts! (not (is-eq target-owner (get item-owner item-data))) ERR_INVALID_AUTHENTICATION)

    (map-set item-registry
      { item-index: item-index }
      (merge item-data { item-owner: target-owner })
    )

    (map-set access-control-registry
      { item-index: item-index, requester-address: target-owner }
      {
        access-granted: true,
        grantor-address: SYSTEM_ORCHESTRATOR,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

