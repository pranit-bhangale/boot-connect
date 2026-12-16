package com.boot.connect.client.internal;

import com.boot.connect.shared.api.ConnectProperties;

/**
 * Strategy contract for validating a normalized client registration policy against YAML rules.
 */
interface ClientPolicyValidator {

    void validate(ResolvedClientPolicy policy, ConnectProperties properties);
}
