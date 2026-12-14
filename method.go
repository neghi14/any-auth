package auth

// Method identifies a credential or verification method.
type Method string

const (
	MethodPassword  Method = "password"
	MethodTOTP      Method = "totp"
	MethodAPIKey    Method = "api_key"
	MethodMagicLink Method = "magiclink"
	MethodOTP       Method = "otp"
)
