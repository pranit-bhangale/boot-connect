package com.boot.connect.client.internal;

import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.ClientSpec;

/**
 * Strategy contract for validating configured OAuth2 client specifications before registration.
 */
interface ClientPolicyValidator {

    void validate(String clientId, ClientSpec spec, ConnectProperties properties);
}
