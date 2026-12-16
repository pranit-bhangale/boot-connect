package com.boot.connect;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;

class ModulithArchitectureTests {

    @Test
    void verifiesModularStructure() {
        ApplicationModules.of(BootConnectApplication.class).verify();
    }
}
