package peers

import "strings"

const redacted = "<redacted>"

// RedactSecrets returns a copy of decoded message data (maps, slices and scalars, as
// encoding/json produces them) with every presharedKey value replaced, so the data can be
// written to the debug log.
func RedactSecrets(data interface{}) interface{} {
	switch v := data.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for key, value := range v {
			if key == "presharedKey" {
				out[key] = redacted
			} else {
				out[key] = RedactSecrets(value)
			}
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, value := range v {
			out[i] = RedactSecrets(value)
		}
		return out
	default:
		return data
	}
}

// redactUAPIConfig returns a WireGuard UAPI config with the private key and preshared key
// values replaced, so the config can be written to the debug log.
func redactUAPIConfig(config string) string {
	lines := strings.Split(config, "\n")
	for i, line := range lines {
		for _, key := range []string{"private_key=", "preshared_key="} {
			if strings.HasPrefix(line, key) {
				lines[i] = key + redacted
			}
		}
	}
	return strings.Join(lines, "\n")
}
