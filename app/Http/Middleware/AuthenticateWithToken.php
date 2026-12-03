<?php

namespace App\Http\Middleware;

use App\Models\User;
use App\Models\UserToken;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class AuthenticateWithToken
{
    public function handle(Request $request, Closure $next): Response
    {
        $plainTextToken = $request->bearerToken();

        if ($plainTextToken === null || $plainTextToken === '') {
            return response()->json(['message' => 'Unauthenticated.'], 401);
        }

        $userToken = UserToken::query()
            ->with('user')
            ->where('token_hash', hash('sha256', $plainTextToken))
            ->first();

        if ($userToken === null) {
            return response()->json(['message' => 'Unauthenticated.'], 401);
        }

        $user = $userToken->user;

        if (! $user instanceof User) {
            return response()->json(['message' => 'Unauthenticated.'], 401);
        }

        $userToken->last_used_at = now();
        $userToken->save();

        $request->setUserResolver(static fn (): User => $user);
        $request->attributes->set('user_token', $userToken);

        return $next($request);
    }
}
