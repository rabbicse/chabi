<?php

namespace App\Http\Middleware;

use App\Exceptions\ChabiAuthException;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware "chabi.permission": requires a valid access token that
 * carries ALL of the listed permissions.
 *
 *     ->middleware('chabi.permission:notes:read')
 *     ->middleware('chabi.permission:notes:read,notes:write')
 *
 * Laravel splits middleware parameters on commas, so the colon inside a
 * permission name is safe.
 */
class ChabiPermission
{
    public function __construct(private readonly ChabiAuthenticate $auth) {}

    public function handle(Request $request, Closure $next, string ...$permissions): Response
    {
        $claims = $this->auth->claims($request);
        $request->attributes->set(ChabiAuthenticate::CLAIMS, $claims);

        $missing = array_diff($permissions, ChabiAuthenticate::stringList($claims, 'permissions'));
        if ($missing !== []) {
            throw ChabiAuthException::forbidden('missing permission: '.implode(', ', $missing));
        }

        return $next($request);
    }
}
