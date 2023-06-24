PRAGMA foreign_keys = 1;

CREATE TABLE permission (
    oid INTEGER NOT NULL PRIMARY KEY ASC,
    uuid TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    resource_type TEXT NOT NULL,
    access TEXT NOT NULL,
    constraint_formula TEXT,
    UNIQUE (resource_type, access, constraint_formula)
);

CREATE TABLE role (
    oid INTEGER NOT NULL PRIMARY KEY ASC,
    uuid TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE role_inheritance_map (
    inheritor_role_oid INTEGER NOT NULL,
    inherited_role_oid INTEGER NOT NULL,
    PRIMARY KEY (inheritor_role_oid, inherited_role_oid),
    FOREIGN KEY (inheritor_role_oid) REFERENCES role(oid),
    FOREIGN KEY (inherited_role_oid) REFERENCES role(oid)
);

CREATE TABLE role_permission_map (
    role_oid INTEGER NOT NULL,
    permission_oid INTEGER NOT NULL,
    PRIMARY KEY (role_oid, permission_oid),
    FOREIGN KEY (role_oid) REFERENCES role(oid),
    FOREIGN KEY (permission_oid) REFERENCES permission(oid)
);

-- user_account contains a user's personal details
CREATE TABLE user_account (
    oid INTEGER NOT NULL PRIMARY KEY ASC,
    user_oid INTEGER NOT NULL,
    firstname TEXT NOT NULL,
    lastname TEXT NOT NULL,
    FOREIGN KEY (user_oid) REFERENCES user_authn(oid)
);

CREATE TABLE authn_token (
    oid INTEGER NOT NULL PRIMARY KEY ASC,
    uuid TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL,
    expiry DATETIME, 
    attempts INTEGER NOT NULL DEFAULT 0
);

-- user_authn contains a user's authentication-specific
-- information, such as username, email, and references
-- to their password token, email verification token, etc
CREATE TABLE user_authn (
    oid INTEGER NOT NULL PRIMARY KEY ASC,
    uuid TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    email_address TEXT NOT NULL UNIQUE,
    password_token_oid INTEGER,
    email_verification_token_oid INTEGER,
    password_recovery_token_oid INTEGER,
    FOREIGN KEY (password_token_oid) REFERENCES authn_token(oid),
    FOREIGN KEY (email_verification_token_oid) REFERENCES authn_token(oid),
    FOREIGN KEY (password_recovery_token_oid) REFERENCES authn_token(oid)
);

CREATE TABLE user_role_map (
    user_oid INTEGER NOT NULL,
    role_oid INTEGER NOT NULL,
    PRIMARY KEY (user_oid, role_oid),
    FOREIGN KEY (user_oid) REFERENCES user_authn(oid),
    FOREIGN KEY (role_oid) REFERENCES role(oid)
);

CREATE TABLE session (
    oid INTEGER NOT NULL PRIMARY KEY ASC,
    uuid TEXT NOT NULL UNIQUE,
    user_oid INTEGER,
    expiry DATETIME NOT NULL,
    FOREIGN KEY (user_oid) REFERENCES user_authn(oid)
);

CREATE TABLE session_role_map (
    session_oid INTEGER NOT NULL,
    role_oid INTEGER NOT NULL,
    PRIMARY KEY (session_oid, role_oid),
    FOREIGN KEY (session_oid) REFERENCES session(oid),
    FOREIGN KEY (role_oid) REFERENCES role(oid)
);


