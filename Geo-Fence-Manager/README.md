# Geofencing Access Control Smart Contract

## Overview

A robust Clarity smart contract for location-based access control with multiple geofenced areas. This contract enables organizations to create virtual boundaries and control access based on user location, time restrictions, and authorization levels.

## Features

### Core Functionality
- **Multiple Geofenced Areas**: Create and manage multiple location-based access zones
- **User Authorization**: Grant and revoke user access to specific areas
- **Time-Based Restrictions**: Configure access hours for each area
- **Access Levels**: Three-tier access system (basic, restricted, high-security)
- **Real-time Location Verification**: Validate user location against geofenced boundaries
- **Comprehensive Logging**: Complete audit trail of all access attempts

### Security Features
- **Admin Role Management**: Multi-level administrative permissions
- **Emergency Override**: Emergency access system for critical situations
- **Contract Pause**: Emergency stop functionality
- **Input Validation**: Comprehensive validation for all inputs
- **Expiration Support**: Time-limited access permissions

## Contract Structure

### Constants
- `PRECISION`: 1,000,000 (6 decimal places for coordinates)
- `MAX_RADIUS`: 10,000,000 (10km maximum radius)
- `MAX_COORDINATE`: 90,000,000 (90 degrees with precision)

### Error Codes
- `ERR_UNAUTHORIZED (100)`: Insufficient permissions
- `ERR_INVALID_COORDINATES (101)`: Invalid latitude/longitude
- `ERR_AREA_NOT_FOUND (102)`: Geofenced area doesn't exist
- `ERR_USER_NOT_FOUND (103)`: User not registered
- `ERR_ALREADY_AUTHORIZED (104)`: User already has access
- `ERR_INVALID_RADIUS (105)`: Radius outside allowed range
- `ERR_AREA_ALREADY_EXISTS (106)`: Area with same ID exists
- `ERR_INVALID_PRECISION (107)`: Coordinate precision error
- `ERR_ACCESS_DENIED (108)`: Access request denied
- `ERR_AREA_INACTIVE (109)`: Area is deactivated
- `ERR_INVALID_TIME_RANGE (110)`: Invalid time configuration
- `ERR_INVALID_PRINCIPAL (111)`: Invalid user address
- `ERR_INVALID_NAME (112)`: Invalid area name
- `ERR_INVALID_AREA_ID (113)`: Invalid area identifier

## Data Structures

### Geofenced Areas
```clarity
{
    name: (string-ascii 64),
    center-lat: int,
    center-lon: int,
    radius: uint,
    is-active: bool,
    created-at: uint,
    access-level: uint,
    time-restricted: bool,
    start-time: uint,
    end-time: uint,
    creator: principal
}
```

### User Area Access
```clarity
{
    authorized: bool,
    access-level: uint,
    granted-at: uint,
    granted-by: principal,
    expires-at: (optional uint)
}
```

### User Permissions
```clarity
{
    is-admin: bool,
    is-active: bool,
    registered-at: uint,
    last-access: uint,
    access-count: uint
}
```

### Access Logs
```clarity
{
    user: principal,
    area-id: uint,
    lat: int,
    lon: int,
    access-granted: bool,
    timestamp: uint,
    access-type: (string-ascii 32)
}
```

## Key Functions

### Administrative Functions

#### Create Geofenced Area
```clarity
(create-geofenced-area 
    (name (string-ascii 64))
    (center-lat int) 
    (center-lon int) 
    (radius uint)
    (access-level uint)
    (time-restricted bool)
    (start-time uint)
    (end-time uint)
)
```
Creates a new geofenced area with specified parameters.

#### Register User
```clarity
(register-user (user principal))
```
Registers a new user in the system.

#### Grant Admin Privileges
```clarity
(grant-admin (user principal))
```
Grants administrative privileges to a user (contract owner only).

#### Authorize User for Area
```clarity
(authorize-user-for-area 
    (user principal) 
    (area-id uint) 
    (access-level uint)
    (expires-at (optional uint))
)
```
Authorizes a user for access to a specific area.

#### Batch Authorize Users
```clarity
(batch-authorize-users 
    (users (list 10 principal)) 
    (area-id uint) 
    (access-level uint)
    (expires-at (optional uint))
)
```
Authorize multiple users for an area in a single transaction.

### User Functions

#### Request Access
```clarity
(request-access (area-id uint) (lat int) (lon int))
```
Request access at a specific location. Validates:
- User authorization for the area
- Location within geofenced boundary
- Current time within allowed hours
- Area is active

### Read-Only Functions

#### Check User Access
```clarity
(check-user-access (user principal) (area-id uint))
```
Check if a user has valid access to an area.

#### Get Area Information
```clarity
(get-area-info (area-id uint))
```
Retrieve complete information about a geofenced area.

#### Calculate Distance
```clarity
(calculate-distance (lat1 int) (lon1 int) (lat2 int) (lon2 int))
```
Calculate distance between two coordinate points.

#### Is Within Geofence
```clarity
(is-within-geofence (area-id uint) (lat int) (lon int))
```
Check if coordinates are within a specific geofenced area.

## Usage Examples

### Setting Up a Geofenced Area

1. **Register Users**:
```clarity
(contract-call? .geofencing-contract register-user 'ST1HTBVD3JG9C05J7HBJTHGR0GGW7KXW28M5JS8QE)
```

2. **Create Geofenced Area**:
```clarity
(contract-call? .geofencing-contract create-geofenced-area 
    "Main Office" 
    40748817    ;; 40.748817 latitude (NYC)
    -73985428   ;; -73.985428 longitude (NYC)
    u100000     ;; 100 meter radius
    u2          ;; Restricted access level
    true        ;; Time restricted
    u9          ;; 9 AM start
    u17         ;; 5 PM end
)
```

3. **Authorize User**:
```clarity
(contract-call? .geofencing-contract authorize-user-for-area 
    'ST1HTBVD3JG9C05J7HBJTHGR0GGW7KXW28M5JS8QE
    u1          ;; Area ID
    u2          ;; Access level
    (some u144000) ;; Expires in ~1000 blocks
)
```

4. **Request Access**:
```clarity
(contract-call? .geofencing-contract request-access 
    u1          ;; Area ID
    40748800    ;; Current latitude
    -73985400   ;; Current longitude
)
```

### Emergency Operations

#### Emergency Override
```clarity
(contract-call? .geofencing-contract emergency-override 
    'ST1HTBVD3JG9C05J7HBJTHGR0GGW7KXW28M5JS8QE
    u1
)
```

#### Contract Management
```clarity
;; Pause contract
(contract-call? .geofencing-contract deactivate-contract)

;; Resume contract
(contract-call? .geofencing-contract reactivate-contract)
```

## Coordinate System

The contract uses integer coordinates with 6 decimal place precision:
- Latitude: -90.000000 to 90.000000 (stored as -90000000 to 90000000)
- Longitude: -180.000000 to 180.000000 (stored as -180000000 to 180000000)
- Radius: Stored in meters with precision factor

## Access Levels

1. **Basic (Level 1)**: Standard access permissions
2. **Restricted (Level 2)**: Enhanced security requirements
3. **High-Security (Level 3)**: Maximum security clearance

## Time Restrictions

Areas can be configured with time-based access:
- `start-time` and `end-time` use 24-hour format (0-23)
- Cross-midnight periods supported (e.g., 22 to 6)
- Time calculation based on block height approximation