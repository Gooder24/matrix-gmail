package codes

import "testing"

// Made-up mails in the shapes the senders use; no real tokens.
func TestFindLink(t *testing.T) {
	hits := [][3]string{
		{"Your secure link to Claude is here",
			"<p>Click the button below to finish signing in. This link expires in 10 minutes.</p>" +
				`<a href="https://claude.example/magic-link#abc123:ZXhhbXBsZQ==" style="x">Sign in</a>` +
				`<a href="https://url1.mail.example/ls/click?upn=help">Contact Support</a>`,
			"https://claude.example/magic-link#abc123:ZXhhbXBsZQ=="},
		{"Your secure link to Claude is here | 2026-12-06 16:04:04",
			"[Claude]\nSign in to Claude\nClick the button below to finish signing in.\n\nSign in<https://claude.example/magic-link#b436:YWJj>\n\n" +
				"Need a hand? Contact Support<https://url1.mail.example/ls/click?upn=x>.\n[https://claude.example/images/email/x.png]<https://url1.mail.example/ls/click?upn=y>",
			"https://claude.example/magic-link#b436:YWJj"},
		{"Log in to Wolt", "Hi,\n\nLog in to Wolt through this link: https://wolt.example/me/magic_login?email=a%40b&token=xyz\n\nThanks",
			"https://wolt.example/me/magic_login?email=a%40b&token=xyz"},
		{"Sign in to Perplexity", "https://www.perplexity.example/api/auth/callback/email?callbackUrl=https%3A%2F%2Fx&token=t1",
			"https://www.perplexity.example/api/auth/callback/email?callbackUrl=https%3A%2F%2Fx&token=t1"},
		{"Prihlásenie do účtu", `<a href="https://shop.example/login?t=1&amp;u=2"><span>Prihlásiť sa</span></a>`,
			"https://shop.example/login?t=1&u=2"},
	}
	for _, c := range hits {
		if got := FindLink(c[0], c[1]); got != c[2] {
			t.Errorf("%q: got %q, want %q", c[0], got, c[2])
		}
	}
	misses := [][2]string{
		{"Security alert: new sign-in to your account", `<a href="https://accounts.example/login/activity?x=1">Sign in</a>`},
		{"Reset your password", `<a href="https://x.example/login?reset=1">Log in</a>`},
		{"Your order has shipped", `<a href="https://shop.example/track?id=1">Track</a> https://shop.example/login?x=1`},
		{"Sign in to Claude", `<a href="http://insecure.example/magic-link#a">Sign in</a>`},
		{"Log in to Wolt", "Log in at https://wolt.example/ any time."},
		{"Sign in to X", `<a href="https://x.example/unsubscribe?u=1">Sign in</a>`},
	}
	for _, c := range misses {
		if got := FindLink(c[0], c[1]); got != "" {
			t.Errorf("miss %q: got %q", c[0], got)
		}
	}
}
