@ApplicationModule(
        id = "token",
        displayName = "JWT Signing & Claim Customization",
        allowedDependencies = {"shared :: api", "client :: api"}
)
package com.boot.connect.token;

import org.springframework.modulith.ApplicationModule;