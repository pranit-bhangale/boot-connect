@ApplicationModule(
        id = "audit",
        displayName = "Authorization Server Audit & Metrics",
        allowedDependencies = {"shared :: api", "token :: api", "client :: api", "identity :: api"}
)
package com.boot.connect.audit;

import org.springframework.modulith.ApplicationModule;
