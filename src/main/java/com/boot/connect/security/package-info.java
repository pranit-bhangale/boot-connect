@ApplicationModule(
        id = "security",
        displayName = "Authorization Server Security Filter Chains",
        allowedDependencies = {"shared :: api", "client :: api", "token :: api", "identity :: api", "registration :: api"}
)
package com.boot.connect.security;

import org.springframework.modulith.ApplicationModule;
