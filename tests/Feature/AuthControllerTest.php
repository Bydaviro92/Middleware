<?php

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Str;

uses(RefreshDatabase::class);

it('issues a bearer token and stores only its hash after successful login', function () {
    $user = User::factory()->create(['password' => 'correct-password']);

    $response = $this->postJson('/api/login', [
        'email' => $user->email,
        'password' => 'correct-password',
    ]);

    $response->assertOk()
        ->assertJsonPath('token_type', 'Bearer')
        ->assertJsonPath('user.id', $user->id)
        ->assertJsonPath('user.email', $user->email);

    $plainTextToken = $response->json('token');

    expect($plainTextToken)->toBeString()->not->toBeEmpty();

    $this->assertDatabaseHas('user_tokens', [
        'user_id' => $user->id,
        'token_hash' => hash('sha256', $plainTextToken),
    ]);
    $this->assertDatabaseMissing('user_tokens', ['token_hash' => $plainTextToken]);
});

it('returns 401 and does not issue a token for invalid credentials', function () {
    $user = User::factory()->create(['password' => 'correct-password']);

    $this->postJson('/api/login', [
        'email' => $user->email,
        'password' => 'incorrect-password',
    ])->assertUnauthorized();

    $this->assertDatabaseMissing('user_tokens', ['user_id' => $user->id]);
});

it('returns 422 when login fields are missing', function () {
    $this->postJson('/api/login', [])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['email', 'password']);
});

it('returns 401 when the user endpoint receives no bearer token', function () {
    $this->getJson('/api/user')->assertUnauthorized();
});

it('returns 401 when the user endpoint receives an invalid bearer token', function () {
    $this->withHeader('Authorization', 'Bearer invalid-token')
        ->getJson('/api/user')
        ->assertUnauthorized();
});

it('returns the authenticated user and records token usage', function () {
    $user = User::factory()->create();
    $plainTextToken = Str::random(64);
    $userToken = $user->tokens()->create([
        'token_hash' => hash('sha256', $plainTextToken),
    ]);

    $response = $this->withHeader('Authorization', 'Bearer '.$plainTextToken)
        ->getJson('/api/user');

    $response->assertOk()
        ->assertJsonPath('user.id', $user->id)
        ->assertJsonPath('user.email', $user->email);

    $userToken->refresh();

    expect($userToken->last_used_at)->not->toBeNull();
});

it('revokes only the bearer token used to log out', function () {
    $user = User::factory()->create();
    $plainTextToken = Str::random(64);
    $logoutToken = $user->tokens()->create([
        'token_hash' => hash('sha256', $plainTextToken),
    ]);
    $otherToken = $user->tokens()->create([
        'token_hash' => hash('sha256', Str::random(64)),
    ]);

    $this->withHeader('Authorization', 'Bearer '.$plainTextToken)
        ->postJson('/api/logout')
        ->assertOk()
        ->assertJsonPath('message', 'Logged out.');

    $this->assertDatabaseMissing('user_tokens', ['id' => $logoutToken->id]);
    $this->assertDatabaseHas('user_tokens', ['id' => $otherToken->id]);
});

it('limits repeated login attempts for the same account and address', function () {
    $credentials = [
        'email' => 'unknown@example.com',
        'password' => 'incorrect-password',
    ];

    foreach (range(1, 5) as $attempt) {
        $this->postJson('/api/login', $credentials)->assertUnauthorized();
    }

    $this->postJson('/api/login', $credentials)->assertTooManyRequests();
});
