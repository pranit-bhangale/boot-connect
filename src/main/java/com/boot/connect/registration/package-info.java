@ApplicationModule(
        id = "registration",
        displayName = "Dynamic Server & Client Registration",
        allowedDependencies = {"shared :: api", "client :: api"}
)
package com.boot.connect.registration;

import org.springframework.modulith.ApplicationModule;
