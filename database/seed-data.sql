.mode csv

-- permission
DROP TABLE IF EXISTS temp;
.import ./database/seed/permission.csv temp
INSERT INTO permission (uuid, name, resource_type, access, constraint_formula) 
    SELECT 
        lower(hex( randomblob(4)) || '-' || hex( randomblob(2))
         || '-' || '4' || substr( hex( randomblob(2)), 2) || '-'
         || substr('AB89', 1 + (abs(random()) % 4) , 1)  ||
         substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
         name, resource_type, access, constraint_formula FROM temp;

-- role
DROP TABLE IF EXISTS temp;
.import ./database/seed/role.csv temp
INSERT INTO role (uuid, name) SELECT 
    lower(hex( randomblob(4)) || '-' || hex( randomblob(2))
         || '-' || '4' || substr( hex( randomblob(2)), 2) || '-'
         || substr('AB89', 1 + (abs(random()) % 4) , 1)  ||
         substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
    name FROM temp;

-- role_hierarchy_map
DROP TABLE IF EXISTS temp;
.import ./database/seed/role-inheritance.csv temp
INSERT INTO role_inheritance_map (inherited_role_oid, inheritor_role_oid) 
    SELECT inherited.oid, inheritor.oid 
    FROM temp, role inheritor, role inherited 
    WHERE temp.inherited_role_oid = inherited.name 
        AND temp.inheritor_role_oid = inheritor.name;

-- role_permission
DROP TABLE IF EXISTS temp;
.import ./database/seed/role-permission.csv temp
INSERT INTO role_permission_map (role_oid, permission_oid)
    SELECT role.oid, permission.oid
    FROM role, permission, temp
    WHERE role.name = temp.role_name AND permission.name = temp.permission_name;

-- user
DROP TABLE IF EXISTS temp;
.import ./database/seed/user.csv temp

-- user password
INSERT INTO authn_token (uuid, token_hash)
    SELECT 
        lower(hex( randomblob(4)) || '-' || hex( randomblob(2))
         || '-' || '4' || substr( hex( randomblob(2)), 2) || '-'
         || substr('AB89', 1 + (abs(random()) % 4) , 1)  ||
         substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
        password_hash FROM temp;

-- user account
INSERT INTO user_authn (uuid, username, email_address, password_token_oid)
    SELECT 
    lower(hex( randomblob(4)) || '-' || hex( randomblob(2))
         || '-' || '4' || substr( hex( randomblob(2)), 2) || '-'
         || substr('AB89', 1 + (abs(random()) % 4) , 1)  ||
         substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))), 
    temp.username, temp.email_address, authn_token.oid
    FROM temp JOIN authn_token WHERE temp.password_hash = authn_token.token_hash;

DROP TABLE IF EXISTS temp;
.import ./database/seed/user-role.csv temp

-- user_role_map
INSERT INTO user_role_map (user_oid, role_oid) 
    SELECT user_authn.oid, role.oid
    FROM user_authn, role, temp
    WHERE temp.username = user_authn.username
    AND temp.role_name = role.name
