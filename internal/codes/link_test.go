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
			"[Claude]\nSign in to Claude\nClick the button below to finish signing in.\n\nSign in<https://claude.example/magic-link#b436:YWJjZGVmZ2hpamts>\n\n" +
				"Need a hand? Contact Support<https://url1.mail.example/ls/click?upn=x>.\n[https://claude.example/images/email/x.png]<https://url1.mail.example/ls/click?upn=y>",
			"https://claude.example/magic-link#b436:YWJjZGVmZ2hpamts"},
		{"Log in to Wolt", "Hi,\n\nLog in to Wolt through this link: https://wolt.example/me/magic_login?email=a%40b&token=xyz\n\nThanks",
			"https://wolt.example/me/magic_login?email=a%40b&token=xyz"},
		{"Sign in to Perplexity", "https://www.perplexity.example/api/auth/callback/email?callbackUrl=https%3A%2F%2Fx&token=t1abcdefghijklmnop",
			"https://www.perplexity.example/api/auth/callback/email?callbackUrl=https%3A%2F%2Fx&token=t1abcdefghijklmnop"},
		{"Prihlásenie do účtu", `<a href="https://shop.example/login?t=abcdefghijklmnop&amp;u=2"><span>Prihlásiť sa</span></a>`,
			"https://shop.example/login?t=abcdefghijklmnop&u=2"},
	}
	hits = append(hits, [3]string{"Secure link to log in to Claude.ai", "Let's get you signed in\nSign in with the secure link below\n\nSign in to Claude.ai<https://claude.example/magic-link?client=ios#993e:YWRtaW5pc3RyYXRpdmE=>\n\nIf you didn't request this email, you can safely ignore it.",
		"https://claude.example/magic-link?client=ios#993e:YWRtaW5pc3RyYXRpdmE="})
	hits = append(hits, [3]string{"Your secure link to Claude is here", "No password needed. Click the button below to finish signing in.\nSign in<https://claude.example/magic-link#c1:YWJjZGVmZ2hpamts>",
		"https://claude.example/magic-link#c1:YWJjZGVmZ2hpamts"})
	hits = append(hits, [3]string{"Your secure link to Claude is here", "To successfully sign in, use the button below.\nSign in<https://claude.example/magic-link#c2:YWJjZGVmZ2hpamts>",
		"https://claude.example/magic-link#c2:YWJjZGVmZ2hpamts"})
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
		// A newsletter with a sign-in header, a promo, a login notice, a reset whose subject says neither.
		{"This week in tech", `Sign in | View in browser <a href="https://news.example/login?utm_source=mail&utm_medium=x">Sign in</a> <a href="https://news.example/p/1?t=abcdefghijklmnopqrstuv">Continue reading</a>`},
		{"Log in to see your Wrapped", `<a href="https://music.example/wrapped?token=abcdefghijklmnopqrst">Open Music</a>`},
		{"Prihláste sa a získajte zľavu", `<a href="https://shop.example/akcia?c=abcdefghijklmnopqrstuv">Pokračovať na akciu</a>`},
		{"Login detected", `New login detected. <a href="https://x.example/login?s=abcdefghijklmnopqrstuv">Log in</a>`},
		{"Your account", "Sign in again after you reset: https://x.example/auth/reset?token=abcdefghijklmnopqrstuv"},
		{"The weekly digest", `<a href="https://blog.example/m/signin?redirect=https%3A%2F%2Fblog.example%2Fp%2F123456&operation=login">Sign in</a>`},
		{"Sign in to Example", `<a href="https://id.example/authorize?client_id=abcdef123456&response_type=code&scope=openid%20email&state=xyz">Sign in</a>`},
		{"Sign-in successful", `You successfully signed in. <a href="https://x.example/login?return_to=%2Fsettings%2Fsecurity%2Fdevices">Sign in</a>`},
		// Success notices worded otherwise, and a login page with OpenID's other parameters.
		{"Prihlásenie do účtu", `Úspešne ste sa prihlásili do svojho účtu. <a href="https://x.example/login?session=abcdefghijklmnopqrst">Prihlásiť sa</a>`},
		{"Přihlášení k účtu", `Úspěšně jste se přihlásili ke svému účtu. <a href="https://x.example/login?session=abcdefghijklmnopqrst">Přihlásit se</a>`},
		{"Your account", `Your login was successful. <a href="https://x.example/login?session=abcdefghijklmnopqrst">Log in</a>`},
		{"Your account", `You signed in successfully on a new phone. <a href="https://x.example/login?session=abcdefghijklmnopqrst">Log in</a>`},
		{"Sign in to Example", `<a href="https://id.example/authorize?audience=https%3A%2F%2Fapi.example&login_hint=someone%40mail.example&prompt=login">Sign in</a>`},
	}
	for _, c := range misses {
		if got := FindLink(c[0], c[1]); got != "" {
			t.Errorf("miss %q: got %q", c[0], got)
		}
	}
}
