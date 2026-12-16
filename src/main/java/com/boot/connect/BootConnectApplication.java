package com.boot.connect;

import com.boot.connect.shared.api.ConnectProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableAsync;

@EnableAsync
@SpringBootApplication
@EnableConfigurationProperties(ConnectProperties.class)
public class BootConnectApplication {

    static void main(String[] args) {
        SpringApplication.run(BootConnectApplication.class, args);
    }

}
