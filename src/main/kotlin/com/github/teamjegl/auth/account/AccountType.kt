package com.github.teamjegl.auth.account

enum class AccountType(
    val allowsInteractiveLogin: Boolean,
    val allowsPasswordReset: Boolean,
    val allowsSocialLogin: Boolean,
) {
    HUMAN(
        allowsInteractiveLogin = true,
        allowsPasswordReset = true,
        allowsSocialLogin = true,
    ),
    AI_AGENT(
        allowsInteractiveLogin = false,
        allowsPasswordReset = false,
        allowsSocialLogin = false,
    ),
}
