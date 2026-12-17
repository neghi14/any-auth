package auth

import "context"

// allow enforces the configured limiter for an operation. A policy limiter
// takes precedence and only applies to operations with an explicit budget;
// the legacy limiter is used when no policy limiter is installed.
func (a *Auth) allow(ctx context.Context, op Operation, subject string) error {
	key := LimitKey(op, subject)
	if a.policyLimiter != nil {
		limit, ok := a.rateLimits[op]
		if !ok {
			return nil
		}
		return AllowPolicy(ctx, a.policyLimiter, key, limit)
	}
	return Allow(ctx, a.limiter, key)
}

func credentialOperation(method Method) Operation {
	if method == MethodTOTP {
		return OperationTOTPVerify
	}
	return OperationPasswordLogin
}

func verificationStartOperation(method Method, purpose Purpose) Operation {
	if purpose == PurposeResetPassword {
		return OperationPasswordReset
	}
	switch method {
	case MethodOTP:
		return OperationOTPIssue
	case MethodMagicLink:
		return OperationMagicLinkIssue
	default:
		return OperationVerification
	}
}

func verificationCompleteOperation(method Method, purpose Purpose) Operation {
	if purpose == PurposeResetPassword {
		return OperationPasswordReset
	}
	if method == MethodOTP {
		return OperationOTPVerify
	}
	return OperationVerification
}
