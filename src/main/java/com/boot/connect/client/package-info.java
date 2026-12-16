@ApplicationModule(
        id = "client",
        displayName = "OAuth2 Registered Client Registry",
        allowedDependencies = {"shared :: api"}
)
package com.boot.connect.client;

import org.springframework.modulith.ApplicationModule;