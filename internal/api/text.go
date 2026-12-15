package api

// Text is user-visible text the backend produces (a notification's title
// and body, a step of an access explanation): a key of the message
// catalog (internal/i18n, listed with its placeholders in the contract's
// messages) and the values of its placeholders. The reader renders it in
// its own language. A Text without a key is no text.
type Text struct {
	Key  string            `json:"key"`
	Args map[string]string `json:"args,omitempty"`
}

// T builds a Text from a key and name, value pairs.
func T(key string, kv ...string) Text {
	t := Text{Key: key}
	if len(kv) > 0 {
		t.Args = make(map[string]string, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			t.Args[kv[i]] = kv[i+1]
		}
	}
	return t
}

// NotifyTitle is the title key of a notification topic.
func NotifyTitle(topic string) string { return "notify." + topic + ".title" }

// NotifyBody is the body key of a notification topic.
func NotifyBody(topic string) string { return "notify." + topic + ".body" }
