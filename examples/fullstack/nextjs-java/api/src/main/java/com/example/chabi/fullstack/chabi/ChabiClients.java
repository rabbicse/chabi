package com.example.chabi.fullstack.chabi;

import com.example.chabi.fullstack.Config;

/** The client for CHABI_TRANSPORT. */
public final class ChabiClients {

    private ChabiClients() {}

    public static ChabiClient create(Config cfg) {
        return switch (cfg.transport()) {
            case "rest" -> RestChabiClient.create(cfg);
            case "graphql" -> GraphqlChabiClient.create(cfg);
            case "grpc" -> GrpcChabiClient.create(cfg);
            default -> throw new IllegalArgumentException("unknown transport " + cfg.transport());
        };
    }
}
