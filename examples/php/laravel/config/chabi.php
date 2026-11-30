<?php

$url = rtrim((string) env('CHABI_URL', 'http://localhost:8080'), '/');

return [

    // Where this application reaches Chabi (API calls and JWKS).
    'url' => $url,

    // The "iss" value required in tokens. It equals Chabi's own
    // CHABI_ISSUER setting. It differs from "url" when this application
    // reaches Chabi on an internal address, such as from inside a container.
    'issuer' => env('CHABI_ISSUER') ?: $url,

    // The only signing algorithm accepted in access tokens: RS256, RS384 or
    // RS512. Must equal Chabi's own CHABI_ACCESS_TOKEN_ALG setting.
    'access_token_alg' => env('CHABI_ACCESS_TOKEN_ALG') ?: 'RS512',

    // The application's client ID. Also the "aud" value required in tokens.
    'client_id' => env('CHABI_CLIENT_ID'),

    // The application's secret. Server-side only: never expose it to a
    // browser, a mobile app or a public repository.
    'client_secret' => env('CHABI_CLIENT_SECRET'),

    // Seconds the JWKS is cached before it is fetched again.
    'jwks_ttl' => 300,

    // Seconds of clock difference tolerated between this server and Chabi.
    'leeway' => 0,

];
