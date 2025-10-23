;; Domain Name Manager
;; Censorship-resistant decentralized DNS registry

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-domain-taken (err u103))
(define-constant err-domain-expired (err u104))
(define-constant err-invalid-domain (err u105))
(define-constant err-dispute-exists (err u106))
(define-constant err-renewal-too-early (err u107))

;; Data Variables
(define-data-var domain-nonce uint u0)
(define-data-var record-nonce uint u0)
(define-data-var dispute-nonce uint u0)
(define-data-var registration-fee uint u1000) ;; Base registration fee
(define-data-var renewal-blocks uint u52560) ;; Approx 1 year in blocks

;; Domain Registry
(define-map domains
  { domain-name: (string-ascii 100) }
  {
    owner: principal,
    registration-block: uint,
    expiration-block: uint,
    last-renewed-block: uint,
    is-active: bool,
    transfer-locked: bool
  }
)

;; DNS Records
(define-map dns-records
  { domain-name: (string-ascii 100), record-id: uint }
  {
    record-type: (string-ascii 10), ;; A, AAAA, CNAME, MX, TXT
    record-value: (string-ascii 200),
    ttl: uint,
    priority: uint, ;; For MX records
    created-block: uint
  }
)

;; Domain Record Count
(define-map domain-record-count
  { domain-name: (string-ascii 100) }
  { count: uint }
)

;; Registration History
(define-map registration-history
  { domain-name: (string-ascii 100), history-id: uint }
  {
    previous-owner: principal,
    new-owner: principal,
    action: (string-ascii 20), ;; REGISTER, TRANSFER, RENEW
    block-height: uint
  }
)

;; Disputes
(define-map domain-disputes
  { dispute-id: uint }
  {
    domain-name: (string-ascii 100),
    challenger: principal,
    reason: (string-ascii 200),
    filed-block: uint,
    is-resolved: bool,
    resolution: (optional (string-ascii 200))
  }
)

;; Subdomain Support
(define-map subdomains
  { parent-domain: (string-ascii 100), subdomain: (string-ascii 100) }
  {
    owner: principal,
    is-active: bool,
    created-block: uint
  }
)

;; Read-only functions

(define-read-only (get-domain (domain-name (string-ascii 100)))
  (map-get? domains { domain-name: domain-name })
)

(define-read-only (get-dns-record (domain-name (string-ascii 100)) (record-id uint))
  (map-get? dns-records { domain-name: domain-name, record-id: record-id })
)

(define-read-only (get-dispute (dispute-id uint))
  (map-get? domain-disputes { dispute-id: dispute-id })
)

(define-read-only (is-domain-available (domain-name (string-ascii 100)))
  (match (map-get? domains { domain-name: domain-name })
    domain
      (if (> stacks-block-height (get expiration-block domain))
        (ok true) ;; Expired, available for re-registration
        (ok false) ;; Still active
      )
    (ok true) ;; Not registered, available
  )
)

(define-read-only (is-domain-expired (domain-name (string-ascii 100)))
  (match (map-get? domains { domain-name: domain-name })
    domain (ok (> stacks-block-height (get expiration-block domain)))
    err-not-found
  )
)

(define-read-only (get-domain-owner (domain-name (string-ascii 100)))
  (match (map-get? domains { domain-name: domain-name })
    domain (ok (get owner domain))
    err-not-found
  )
)

(define-read-only (get-registration-fee)
  (ok (var-get registration-fee))
)

;; Private functions

(define-private (record-history (domain-name (string-ascii 100)) (prev-owner principal) (new-owner principal) (action (string-ascii 20)))
  (let
    (
      (history-id (var-get domain-nonce))
    )
    (map-set registration-history
      { domain-name: domain-name, history-id: history-id }
      {
        previous-owner: prev-owner,
        new-owner: new-owner,
        action: action,
        block-height: stacks-block-height
      }
    )
    true
  )
)

;; Public functions

(define-public (register-domain (domain-name (string-ascii 100)))
  (let
    (
      (existing-domain (map-get? domains { domain-name: domain-name }))
      (expiration (+ stacks-block-height (var-get renewal-blocks)))
    )
    (asserts! (> (len domain-name) u0) err-invalid-domain)
    (match existing-domain
      domain
        ;; Domain exists - check if expired
        (if (> stacks-block-height (get expiration-block domain))
          (begin
            (map-set domains
              { domain-name: domain-name }
              {
                owner: tx-sender,
                registration-block: stacks-block-height,
                expiration-block: expiration,
                last-renewed-block: stacks-block-height,
                is-active: true,
                transfer-locked: false
              }
            )
            (record-history domain-name (get owner domain) tx-sender "REREGISTER")
            (ok true)
          )
          err-domain-taken
        )
      ;; Domain doesn't exist - register it
      (begin
        (map-set domains
          { domain-name: domain-name }
          {
            owner: tx-sender,
            registration-block: stacks-block-height,
            expiration-block: expiration,
            last-renewed-block: stacks-block-height,
            is-active: true,
            transfer-locked: false
          }
        )
        (record-history domain-name tx-sender tx-sender "REGISTER")
        (ok true)
      )
    )
  )
)

(define-public (renew-domain (domain-name (string-ascii 100)))
  (let
    (
      (domain (unwrap! (map-get? domains { domain-name: domain-name }) err-not-found))
      (new-expiration (+ (get expiration-block domain) (var-get renewal-blocks)))
    )
    (asserts! (is-eq tx-sender (get owner domain)) err-unauthorized)
    (asserts! (get is-active domain) err-domain-expired)
    (map-set domains
      { domain-name: domain-name }
      (merge domain {
        expiration-block: new-expiration,
        last-renewed-block: stacks-block-height
      })
    )
    (record-history domain-name tx-sender tx-sender "RENEW")
    (ok new-expiration)
  )
)

(define-public (add-dns-record
  (domain-name (string-ascii 100))
  (record-type (string-ascii 10))
  (record-value (string-ascii 200))
  (ttl uint)
  (priority uint))
  (let
    (
      (domain (unwrap! (map-get? domains { domain-name: domain-name }) err-not-found))
      (record-count-data (default-to { count: u0 } (map-get? domain-record-count { domain-name: domain-name })))
      (record-id (get count record-count-data))
    )
    (asserts! (is-eq tx-sender (get owner domain)) err-unauthorized)
    (asserts! (get is-active domain) err-domain-expired)
    (asserts! (<= stacks-block-height (get expiration-block domain)) err-domain-expired)
    
    (map-set dns-records
      { domain-name: domain-name, record-id: record-id }
      {
        record-type: record-type,
        record-value: record-value,
        ttl: ttl,
        priority: priority,
        created-block: stacks-block-height
      }
    )
    
    (map-set domain-record-count
      { domain-name: domain-name }
      { count: (+ record-id u1) }
    )
    
    (ok record-id)
  )
)

(define-public (update-dns-record
  (domain-name (string-ascii 100))
  (record-id uint)
  (record-value (string-ascii 200))
  (ttl uint))
  (let
    (
      (domain (unwrap! (map-get? domains { domain-name: domain-name }) err-not-found))
      (record (unwrap! (map-get? dns-records { domain-name: domain-name, record-id: record-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender (get owner domain)) err-unauthorized)
    (map-set dns-records
      { domain-name: domain-name, record-id: record-id }
      (merge record { record-value: record-value, ttl: ttl })
    )
    (ok true)
  )
)

(define-public (transfer-domain (domain-name (string-ascii 100)) (new-owner principal))
  (let
    (
      (domain (unwrap! (map-get? domains { domain-name: domain-name }) err-not-found))
    )
    (asserts! (is-eq tx-sender (get owner domain)) err-unauthorized)
    (asserts! (not (get transfer-locked domain)) err-unauthorized)
    (asserts! (get is-active domain) err-domain-expired)
    (map-set domains
      { domain-name: domain-name }
      (merge domain { owner: new-owner })
    )
    (record-history domain-name tx-sender new-owner "TRANSFER")
    (ok true)
  )
)

(define-public (lock-transfer (domain-name (string-ascii 100)))
  (let
    (
      (domain (unwrap! (map-get? domains { domain-name: domain-name }) err-not-found))
    )
    (asserts! (is-eq tx-sender (get owner domain)) err-unauthorized)
    (map-set domains
      { domain-name: domain-name }
      (merge domain { transfer-locked: true })
    )
    (ok true)
  )
)

(define-public (unlock-transfer (domain-name (string-ascii 100)))
  (let
    (
      (domain (unwrap! (map-get? domains { domain-name: domain-name }) err-not-found))
    )
    (asserts! (is-eq tx-sender (get owner domain)) err-unauthorized)
    (map-set domains
      { domain-name: domain-name }
      (merge domain { transfer-locked: false })
    )
    (ok true)
  )
)

(define-public (file-dispute (domain-name (string-ascii 100)) (reason (string-ascii 200)))
  (let
    (
      (dispute-id (var-get dispute-nonce))
      (domain (unwrap! (map-get? domains { domain-name: domain-name }) err-not-found))
    )
    (map-set domain-disputes
      { dispute-id: dispute-id }
      {
        domain-name: domain-name,
        challenger: tx-sender,
        reason: reason,
        filed-block: stacks-block-height,
        is-resolved: false,
        resolution: none
      }
    )
    (var-set dispute-nonce (+ dispute-id u1))
    (ok dispute-id)
  )
)

(define-public (resolve-dispute (dispute-id uint) (resolution (string-ascii 200)))
  (let
    (
      (dispute (unwrap! (map-get? domain-disputes { dispute-id: dispute-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set domain-disputes
      { dispute-id: dispute-id }
      (merge dispute { is-resolved: true, resolution: (some resolution) })
    )
    (ok true)
  )
)

(define-public (create-subdomain (parent-domain (string-ascii 100)) (subdomain (string-ascii 100)))
  (let
    (
      (parent (unwrap! (map-get? domains { domain-name: parent-domain }) err-not-found))
    )
    (asserts! (is-eq tx-sender (get owner parent)) err-unauthorized)
    (map-set subdomains
      { parent-domain: parent-domain, subdomain: subdomain }
      {
        owner: tx-sender,
        is-active: true,
        created-block: stacks-block-height
      }
    )
    (ok true)
  )
)

(define-public (update-registration-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set registration-fee new-fee)
    (ok true)
  )
)

;; title: domain-name-manager
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

