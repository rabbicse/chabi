<?php

namespace App\Http\Middleware;

use App\Exceptions\ChabiAuthException;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware "chabi.role": requires a valid access token that carries
 * AT LEAST ONE of the listed roles.
 *
 *     ->middleware('chabi.role:editor')
 *     ->middleware('chabi.role:editor,admin')
 */
class ChabiRole
{
    public function __construct(private readonly ChabiAuthenticate $auth) {}

    public function handle(Request $request, Closure $next, string ...$roles): Response
    {
        $claims = $this->auth->claims($request);
        $request->attributes->set(ChabiAuthenticate::CLAIMS, $claims);

        if (array_intersect($roles, ChabiAuthenticate::stringList($claims, 'roles')) === []) {
            throw ChabiAuthException::forbidden('requires role: '.implode(' or ', $roles));
        }

        return $next($request);
    }
}
