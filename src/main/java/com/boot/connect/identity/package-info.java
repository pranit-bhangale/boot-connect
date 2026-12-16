@ApplicationModule(
        id = "identity",
        displayName = "OIDC User Identity Management",
        allowedDependencies = {"shared :: api"}
)
package com.boot.connect.identity;

import org.springframework.modulith.ApplicationModule;
