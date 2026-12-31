package websocket

// redactSecrets returns data for logging, with the user token hidden. Data
// itself is not changed, since it is still sent to the server.
func redactSecrets(data any) any {
	fields, ok := data.(map[string]any)
	if !ok {
		return data
	}
	token, ok := fields["userToken"]
	if !ok || token == "" {
		return data
	}
	redacted := make(map[string]any, len(fields))
	for key, value := range fields {
		redacted[key] = value
	}
	redacted["userToken"] = "[redacted]"
	return redacted
}
