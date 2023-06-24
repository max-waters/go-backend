This repository is a personal project, and work in progress, and is used as a testing ground for various useful features of a web app backend.

It implements security features such as:
- Hierarchical role-based access control (RBAC) with fine-grained permissions
- Minimum authentication time
- Salted and hashed passwords
- Signed JWT with session ID
- Email verification on account creation

Security features not yet implemented:
- Timeout and rate-limiting middleware
- Manual password reset with email verification
- RBAC configuration endpoints

It is also an experiment in implementing a hexagonal architecture in Go.

# Usage

Requirements:
- `SQLite v3`
- `Go 1.22`

To run in debug mode:
```
make db
make keys
make debug
```

To run all tests:
```
make test
```

For direct database access:
```
make sqlite
```

# Security Features

## Authentication
- Currently only password-based authentication is supported.
- Password checking has a minimum time to prevent user enumeration.
- Authentication fails permanently after a set number of failed attempts.
- On succesful authentication, a signed JWT with a session ID is returned.
- Authentication middleware checks the request for a JWT containing the ID of a valid session. If found, the session's roles etc are retrieved from the database, otherwise a session with role of `guest` is supplied.
 
## Authorization
- Authorization is implemented through hierarchical RBAC with fine-grained permissions.
- CEL formulae define fine-grained permissions (eg, a formula can allow a user to edit their own details but no others).
- Default roles and permissions are defined in `database/seed/role.csv` etc.
- Role hierarchy and permissions are in principal configurable (although the endpoints to edit the RBAC behaviour have not been implemented yet).
- Authorization middleware checks session's access to *endpoints* before service functions are called.

## Account Creation
- Users self-register by supplying a username, email address and password with `POST /user`.
- A verification token is sent to the supplied email address (not implemented, DI is used for testing).
- Users verify by supplying the token to `POST /user/{userId}/verify`.
- To prevent user enumeration:
    - If the email address or username is taken, a different email is sent to the current address.
    - The `POST /user` handler has a minimum execution time.

## Database
- Passwords etc are hashed and salted with `bcrypt` before storage
- Passwords are not stored in an obviously named table in case of SQL injection (`user_authn`) 

# Architecture Features

## Database
SQLITE is used for simplicity. This would never be used in production!

## Hexagonal Architecture
- Ports are implemented as interfaces in `app/service/ports.go`:
 - The inbound port defines the functions exposed by the application core, ie the business logic.
 - Outbound ports specify the adapters used by the core, ie the database and the notification/email adapter.
- The API adapter is defined in `app/api`. It defines REST endpoints, and depends only on the inbound port.
- The application core is defined in `app/service/service.go`. It depends only on the outbound ports.
- The database adapter is defined in `app/db/db.go` etc.

### Dependency Injection
Inversion of control was not particularly useful here.
Rather than using mocks when testing, it made more sense to use a real service connected to a real database with modified transaction behaviour that isolates tests (`testutil/testutil.go`).
An exception is the notification/email adapter.

### Package Structure
- Different packages maintain their own versions of each datatype (eg `service.Session` and `db.Session`)
 - Allows packages to define their own functions, annotations, etc on the type
 - These types often have identical fields, but Go's type conversion removes the need for boilerplate translation or DTOs
