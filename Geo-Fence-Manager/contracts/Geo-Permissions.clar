;; Geofencing Access Control Smart Contract
;; A robust contract for location-based access control with multiple geofenced areas

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_INVALID_COORDINATES (err u101))
(define-constant ERR_AREA_NOT_FOUND (err u102))
(define-constant ERR_USER_NOT_FOUND (err u103))
(define-constant ERR_ALREADY_AUTHORIZED (err u104))
(define-constant ERR_INVALID_RADIUS (err u105))
(define-constant ERR_AREA_ALREADY_EXISTS (err u106))
(define-constant ERR_INVALID_PRECISION (err u107))
(define-constant ERR_ACCESS_DENIED (err u108))
(define-constant ERR_AREA_INACTIVE (err u109))
(define-constant ERR_INVALID_TIME_RANGE (err u110))
(define-constant ERR_INVALID_PRINCIPAL (err u111))
(define-constant ERR_INVALID_NAME (err u112))
(define-constant ERR_INVALID_AREA_ID (err u113))

;; Precision multiplier for coordinate calculations (6 decimal places)
(define-constant PRECISION u1000000)
(define-constant MAX_RADIUS u10000000) ;; 10km in meters with precision
(define-constant MAX_COORDINATE 90000000) ;; 90 degrees with precision (as int)

;; Zero principal for validation
(define-constant ZERO_PRINCIPAL 'ST000000000000000000002AMW42H)

;; Data Variables
(define-data-var contract-active bool true)
(define-data-var area-counter uint u0)
(define-data-var access-log-counter uint u0)

;; Data Maps

;; Geofenced areas with enhanced properties
(define-map geofenced-areas
    { area-id: uint }
    {
        name: (string-ascii 64),
        center-lat: int,
        center-lon: int,
        radius: uint,
        is-active: bool,
        created-at: uint,
        access-level: uint, ;; 1=basic, 2=restricted, 3=high-security
        time-restricted: bool,
        start-time: uint, ;; Hour in 24h format (0-23)
        end-time: uint,   ;; Hour in 24h format (0-23)
        creator: principal
    }
)

;; User authorization for specific areas
(define-map user-area-access
    { user: principal, area-id: uint }
    {
        authorized: bool,
        access-level: uint,
        granted-at: uint,
        granted-by: principal,
        expires-at: (optional uint)
    }
)

;; Global user permissions
(define-map user-permissions
    { user: principal }
    {
        is-admin: bool,
        is-active: bool,
        registered-at: uint,
        last-access: uint,
        access-count: uint
    }
)

;; Access logs for audit trail
(define-map access-logs
    { log-id: uint }
    {
        user: principal,
        area-id: uint,
        lat: int,
        lon: int,
        access-granted: bool,
        timestamp: uint,
        access-type: (string-ascii 32)
    }
)

;; Emergency override principals
(define-map emergency-contacts
    { contact: principal }
    { is-emergency-contact: bool }
)

;; Input validation functions

;; Validate principal is not zero address
(define-read-only (is-valid-principal (user principal))
    (not (is-eq user ZERO_PRINCIPAL))
)

;; Validate string name is not empty and within length limits
(define-read-only (is-valid-name (name (string-ascii 64)))
    (and 
        (> (len name) u0)
        (<= (len name) u64)
    )
)

;; Validate area ID exists and is valid
(define-read-only (is-valid-area-id (area-id uint))
    (and 
        (> area-id u0)
        (<= area-id (var-get area-counter))
    )
)

;; Read-only functions

;; Check if user is contract owner or admin
(define-read-only (is-authorized-admin (user principal))
    (or 
        (is-eq user CONTRACT_OWNER)
        (match (map-get? user-permissions { user: user })
            user-perms (get is-admin user-perms)
            false
        )
    )
)

;; Validate coordinates
(define-read-only (are-coordinates-valid (lat int) (lon int))
    (and 
        (>= lat (- MAX_COORDINATE))
        (<= lat MAX_COORDINATE)
        (>= lon (- (* MAX_COORDINATE 2)))
        (<= lon (* MAX_COORDINATE 2))
    )
)

;; Calculate distance between two points using simplified distance formula
;; Returns distance in meters (with precision factor)
(define-read-only (calculate-distance (lat1 int) (lon1 int) (lat2 int) (lon2 int))
    (let (
        (dlat (if (>= lat2 lat1) (- lat2 lat1) (- lat1 lat2)))
        (dlon (if (>= lon2 lon1) (- lon2 lon1) (- lon1 lon2)))
        (lat-diff-sq (* dlat dlat))
        (lon-diff-sq (* dlon dlon))
        (distance-sq (+ lat-diff-sq lon-diff-sq))
        (distance-sq-uint (to-uint distance-sq))
    )
    ;; Simplified distance calculation (not geodesic, but sufficient for most use cases)
    ;; Converting to approximate meters: 1 degree ~= 111,000 meters
    (/ (* distance-sq-uint u111) u1000)
    )
)

;; Check if coordinates are within a geofenced area
(define-read-only (is-within-geofence (area-id uint) (lat int) (lon int))
    (match (map-get? geofenced-areas { area-id: area-id })
        area-data 
        (let (
            (distance (calculate-distance 
                lat lon 
                (get center-lat area-data) 
                (get center-lon area-data)
            ))
        )
        (<= distance (get radius area-data))
        )
        false
    )
)

;; Check if current time is within allowed access hours
(define-read-only (is-time-allowed (area-id uint))
    (match (map-get? geofenced-areas { area-id: area-id })
        area-data
        (if (get time-restricted area-data)
            (let (
                (current-hour (mod (/ stacks-block-height u144) u24)) ;; Approximate hour calculation
                (start-hour (get start-time area-data))
                (end-hour (get end-time area-data))
            )
            (if (<= start-hour end-hour)
                (and (>= current-hour start-hour) (<= current-hour end-hour))
                (or (>= current-hour start-hour) (<= current-hour end-hour))
            )
            )
            true
        )
        true
    )
)

;; Get area information
(define-read-only (get-area-info (area-id uint))
    (map-get? geofenced-areas { area-id: area-id })
)

;; Get user access information for specific area
(define-read-only (get-user-area-access (user principal) (area-id uint))
    (map-get? user-area-access { user: user, area-id: area-id })
)

;; Get user permissions
(define-read-only (get-user-permissions (user principal))
    (map-get? user-permissions { user: user })
)

;; Check if user has valid access to area
(define-read-only (check-user-access (user principal) (area-id uint))
    (match (map-get? user-area-access { user: user, area-id: area-id })
        access-data
        (and 
            (get authorized access-data)
            (match (get expires-at access-data)
                expiry-time (> expiry-time stacks-block-height)
                true
            )
        )
        false
    )
)

;; Get total number of areas
(define-read-only (get-area-count)
    (var-get area-counter)
)

;; List all areas (helper function - returns area IDs)
(define-read-only (get-area-list (start uint) (limit uint))
    (let (
        (total-areas (var-get area-counter))
        (end-index (if (> (+ start limit) total-areas) total-areas (+ start limit)))
    )
    (map + 
        (list start)
        (generate-sequence u0 (- end-index start))
    )
    )
)

;; Generate sequence helper function
(define-read-only (generate-sequence (start uint) (length uint))
    (if (is-eq length u0)
        (list)
        (if (is-eq length u1)
            (list start)
            (if (is-eq length u2)
                (list start (+ start u1))
                (if (is-eq length u3)
                    (list start (+ start u1) (+ start u2))
                    (if (is-eq length u4)
                        (list start (+ start u1) (+ start u2) (+ start u3))
                        (list start (+ start u1) (+ start u2) (+ start u3) (+ start u4))
                    )
                )
            )
        )
    )
)

;; Public functions

;; Initialize or register a user
(define-public (register-user (user principal))
    (let (
        (validated-user (begin
            (asserts! (is-valid-principal user) ERR_INVALID_PRINCIPAL)
            user
        ))
    )
    (begin
        (asserts! (is-authorized-admin tx-sender) ERR_UNAUTHORIZED)
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        
        (map-set user-permissions
            { user: validated-user }
            {
                is-admin: false,
                is-active: true,
                registered-at: stacks-block-height,
                last-access: u0,
                access-count: u0
            }
        )
        (ok true)
    ))
)

;; Grant admin privileges
(define-public (grant-admin (user principal))
    (let (
        (validated-user (begin
            (asserts! (is-valid-principal user) ERR_INVALID_PRINCIPAL)
            user
        ))
    )
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        
        (match (map-get? user-permissions { user: validated-user })
            existing-perms
            (map-set user-permissions
                { user: validated-user }
                (merge existing-perms { is-admin: true })
            )
            (map-set user-permissions
                { user: validated-user }
                {
                    is-admin: true,
                    is-active: true,
                    registered-at: stacks-block-height,
                    last-access: u0,
                    access-count: u0
                }
            )
        )
        (ok true)
    ))
)

;; Create a new geofenced area
(define-public (create-geofenced-area 
    (name (string-ascii 64))
    (center-lat int) 
    (center-lon int) 
    (radius uint)
    (access-level uint)
    (time-restricted bool)
    (start-time uint)
    (end-time uint)
)
    (let (
        (new-area-id (+ (var-get area-counter) u1))
        (validated-name (begin
            (asserts! (is-valid-name name) ERR_INVALID_NAME)
            name
        ))
    )
    (begin
        (asserts! (is-authorized-admin tx-sender) ERR_UNAUTHORIZED)
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        (asserts! (are-coordinates-valid center-lat center-lon) ERR_INVALID_COORDINATES)
        (asserts! (and (> radius u0) (<= radius MAX_RADIUS)) ERR_INVALID_RADIUS)
        (asserts! (and (>= access-level u1) (<= access-level u3)) ERR_UNAUTHORIZED)
        (asserts! (if time-restricted 
            (and (< start-time u24) (< end-time u24)) 
            true) ERR_INVALID_TIME_RANGE)
        
        (map-set geofenced-areas
            { area-id: new-area-id }
            {
                name: validated-name,
                center-lat: center-lat,
                center-lon: center-lon,
                radius: radius,
                is-active: true,
                created-at: stacks-block-height,
                access-level: access-level,
                time-restricted: time-restricted,
                start-time: start-time,
                end-time: end-time,
                creator: tx-sender
            }
        )
        
        (var-set area-counter new-area-id)
        (ok new-area-id)
    ))
)

;; Authorize user for specific area
(define-public (authorize-user-for-area 
    (user principal) 
    (area-id uint) 
    (access-level uint)
    (expires-at (optional uint))
)
    (let (
        (validated-user (begin
            (asserts! (is-valid-principal user) ERR_INVALID_PRINCIPAL)
            user
        ))
        (validated-area-id (begin
            (asserts! (> area-id u0) ERR_INVALID_AREA_ID)
            area-id
        ))
        (validated-expires-at (match expires-at
            some-expiry (begin
                (asserts! (> some-expiry stacks-block-height) ERR_INVALID_TIME_RANGE)
                some-expiry
            )
            u0
        ))
        (final-expires-at (if (is-some expires-at)
            (some validated-expires-at)
            none
        ))
    )
    (begin
        (asserts! (is-authorized-admin tx-sender) ERR_UNAUTHORIZED)
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        (asserts! (is-some (map-get? geofenced-areas { area-id: validated-area-id })) ERR_AREA_NOT_FOUND)
        (asserts! (and (>= access-level u1) (<= access-level u3)) ERR_UNAUTHORIZED)
        
        (map-set user-area-access
            { user: validated-user, area-id: validated-area-id }
            {
                authorized: true,
                access-level: access-level,
                granted-at: stacks-block-height,
                granted-by: tx-sender,
                expires-at: final-expires-at
            }
        )
        (ok true)
    ))
)

;; Revoke user access for specific area
(define-public (revoke-user-access (user principal) (area-id uint))
    (let (
        (validated-user (begin
            (asserts! (is-valid-principal user) ERR_INVALID_PRINCIPAL)
            user
        ))
        (validated-area-id (begin
            (asserts! (> area-id u0) ERR_INVALID_AREA_ID)
            area-id
        ))
    )
    (begin
        (asserts! (is-authorized-admin tx-sender) ERR_UNAUTHORIZED)
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        
        (match (map-get? user-area-access { user: validated-user, area-id: validated-area-id })
            existing-access
            (map-set user-area-access
                { user: validated-user, area-id: validated-area-id }
                (merge existing-access { authorized: false })
            )
            false ;; User access doesn't exist
        )
        (ok true)
    ))
)

;; Request access at specific location
(define-public (request-access (area-id uint) (lat int) (lon int))
    (let (
        (log-id (+ (var-get access-log-counter) u1))
        (area-info (unwrap! (map-get? geofenced-areas { area-id: area-id }) ERR_AREA_NOT_FOUND))
        (user-access (check-user-access tx-sender area-id))
        (within-geofence (is-within-geofence area-id lat lon))
        (time-allowed (is-time-allowed area-id))
        (area-active (get is-active area-info))
        (access-granted (and user-access within-geofence time-allowed area-active))
    )
    (begin
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        (asserts! (are-coordinates-valid lat lon) ERR_INVALID_COORDINATES)
        (asserts! area-active ERR_AREA_INACTIVE)
        
        ;; Update user last access time and count
        (match (map-get? user-permissions { user: tx-sender })
            user-perms
            (map-set user-permissions
                { user: tx-sender }
                (merge user-perms 
                    { 
                        last-access: stacks-block-height,
                        access-count: (+ (get access-count user-perms) u1)
                    }
                )
            )
            false ;; User not registered
        )
        
        ;; Log the access attempt
        (map-set access-logs
            { log-id: log-id }
            {
                user: tx-sender,
                area-id: area-id,
                lat: lat,
                lon: lon,
                access-granted: access-granted,
                timestamp: stacks-block-height,
                access-type: "location-check"
            }
        )
        
        (var-set access-log-counter log-id)
        
        (if access-granted
            (ok "ACCESS_GRANTED")
            ERR_ACCESS_DENIED
        )
    ))
)

;; Update area status (activate/deactivate)
(define-public (update-area-status (area-id uint) (is-active bool))
    (let (
        (validated-area-id (begin
            (asserts! (> area-id u0) ERR_INVALID_AREA_ID)
            area-id
        ))
    )
    (begin
        (asserts! (is-authorized-admin tx-sender) ERR_UNAUTHORIZED)
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        
        (match (map-get? geofenced-areas { area-id: validated-area-id })
            area-data
            (map-set geofenced-areas
                { area-id: validated-area-id }
                (merge area-data { is-active: is-active })
            )
            false
        )
        (ok true)
    ))
)

;; Emergency access override
(define-public (emergency-override (user principal) (area-id uint))
    (let (
        (validated-user (begin
            (asserts! (is-valid-principal user) ERR_INVALID_PRINCIPAL)
            user
        ))
        (validated-area-id (begin
            (asserts! (> area-id u0) ERR_INVALID_AREA_ID)
            area-id
        ))
    )
    (begin
        (asserts! (or 
            (is-eq tx-sender CONTRACT_OWNER)
            (match (map-get? emergency-contacts { contact: tx-sender })
                contact-data (get is-emergency-contact contact-data)
                false
            )
        ) ERR_UNAUTHORIZED)
        
        (let (
            (log-id (+ (var-get access-log-counter) u1))
        )
        (map-set access-logs
            { log-id: log-id }
            {
                user: validated-user,
                area-id: validated-area-id,
                lat: 0,
                lon: 0,
                access-granted: true,
                timestamp: stacks-block-height,
                access-type: "emergency-override"
            }
        )
        
        (var-set access-log-counter log-id)
        (ok "EMERGENCY_ACCESS_GRANTED")
        )
    ))
)

;; Add emergency contact
(define-public (add-emergency-contact (contact principal))
    (let (
        (validated-contact (begin
            (asserts! (is-valid-principal contact) ERR_INVALID_PRINCIPAL)
            contact
        ))
    )
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (map-set emergency-contacts { contact: validated-contact } { is-emergency-contact: true })
        (ok true)
    ))
)

;; Deactivate contract (emergency stop)
(define-public (deactivate-contract)
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set contract-active false)
        (ok true)
    )
)

;; Reactivate contract
(define-public (reactivate-contract)
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set contract-active true)
        (ok true)
    )
)

;; Helper function for batch authorization
(define-private (authorize-user-helper 
    (user principal) 
    (context { area-id: uint, access-level: uint, expires-at: (optional uint), result: (response bool uint) })
)
    (let (
        (area-id (get area-id context))
        (access-level (get access-level context))
        (expires-at (get expires-at context))
        (previous-result (get result context))
    )
    (match previous-result
        success 
        (let (
            (auth-result (begin
                (map-set user-area-access
                    { user: user, area-id: area-id }
                    {
                        authorized: true,
                        access-level: access-level,
                        granted-at: stacks-block-height,
                        granted-by: tx-sender,
                        expires-at: expires-at
                    }
                )
                (ok true)
            ))
        )
        (merge context { result: auth-result })
        )
        error-code (merge context { result: (err error-code) })
    )
    )
)

;; Batch authorize users for area
(define-public (batch-authorize-users 
    (users (list 10 principal)) 
    (area-id uint) 
    (access-level uint)
    (expires-at (optional uint))
)
    (begin
        (asserts! (is-authorized-admin tx-sender) ERR_UNAUTHORIZED)
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        (asserts! (is-some (map-get? geofenced-areas { area-id: area-id })) ERR_AREA_NOT_FOUND)
        (asserts! (and (>= access-level u1) (<= access-level u3)) ERR_UNAUTHORIZED)
        
        (let (
            (context {
                area-id: area-id,
                access-level: access-level,
                expires-at: expires-at,
                result: (ok true)
            })
            (final-result (fold authorize-user-helper users context))
        )
        (get result final-result)
        )
    )
)

;; Get access log
(define-read-only (get-access-log (log-id uint))
    (map-get? access-logs { log-id: log-id })
)

;; Get recent access logs for user
(define-read-only (get-user-recent-logs (user principal) (limit uint))
    (let (
        (current-log-id (var-get access-log-counter))
        (start-id (if (> current-log-id limit) (- current-log-id limit) u0))
    )
    ;; This is a simplified version - in production, you'd implement proper pagination
    current-log-id
    )
)