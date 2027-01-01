"""
Page behind the emailed link (`/reset#token=...`).

The token is in the part of the address after `#`, which browsers do not send to servers, so it does
not appear in access logs. The script removes it from the address bar once it has been read.
"""

RESET_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex" />
  <title>Choose a new password | F-44</title>
  <link rel="icon" href="/favicon.ico" />
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 20px; background: #f6f8fa; color: #0b0d11;
      font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Helvetica, Arial, sans-serif; }
    main { width: 100%; max-width: 420px; background: #fff; border: 1px solid rgba(15,23,42,.14); border-radius: 12px; padding: 28px; }
    h1 { font-size: 24px; line-height: 1.25; margin: 0 0 6px; }
    p { margin: 0 0 14px; color: #4b5563; }
    label { display: block; font-weight: 600; font-size: 14px; margin: 14px 0 6px; }
    input { width: 100%; font: inherit; padding: 11px 12px; border: 1px solid rgba(15,23,42,.35); border-radius: 8px; }
    button, .button { display: inline-block; margin-top: 18px; font: inherit; font-weight: 600; padding: 11px 18px; border: 0; border-radius: 8px;
      background: #b84300; color: #fff; cursor: pointer; text-decoration: none; }
    button:disabled { opacity: .6; cursor: default; }
    :focus-visible { outline: 3px solid #1d4ed8; outline-offset: 2px; }
    #error { color: #b3261e; font-weight: 600; margin: 14px 0 0; }
    [hidden] { display: none !important; }
  </style>
</head>
<body>
  <main>
    <form id="form" hidden>
      <h1>Choose a new password</h1>
      <p>Use at least 10 characters. You will be signed out on every device.</p>
      <label for="pw1">New password</label>
      <input id="pw1" type="password" autocomplete="new-password" maxlength="128" />
      <label for="pw2">Type it again</label>
      <input id="pw2" type="password" autocomplete="new-password" maxlength="128" />
      <p id="error" role="alert"></p>
      <button id="save">Save password</button>
    </form>
    <div id="done" hidden>
      <h1>Password changed</h1>
      <p>Sign in with your new password.</p>
      <a class="button" href="/app">Sign in</a>
    </div>
    <div id="bad" hidden>
      <h1>This link doesn't work</h1>
      <p>It may have expired or already been used. Links last 30 minutes and work once. On the sign-in page, type your email and press <strong>Forgot password?</strong> to get a new one.</p>
      <a class="button" href="/app">Go to sign in</a>
    </div>
    <noscript><p>Turn on JavaScript to change your password.</p></noscript>
  </main>
<script>
  const $ = id => document.getElementById(id);
  const show = id => ['form', 'done', 'bad'].forEach(x => { $(x).hidden = x !== id; });
  const token = new URLSearchParams(location.hash.slice(1)).get('token') || '';
  history.replaceState(null, '', location.pathname);
  show(token ? 'form' : 'bad');
  $('form').addEventListener('submit', async ev => {
    ev.preventDefault();
    const password = $('pw1').value;
    $('error').textContent = password.length < 10 ? 'Use at least 10 characters.'
      : password !== $('pw2').value ? 'The two passwords are different.' : '';
    if ($('error').textContent) return;
    $('save').disabled = true;
    try {
      const res = await fetch('/api/v1/auth/password/reset', {
        method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, password }),
      });
      if (res.ok) return show('done');
      if (res.status === 400) return show('bad');
      $('error').textContent = res.status === 429 ? 'Too many tries. Wait a few minutes and try again.' : 'That did not work. Try again in a minute.';
    } catch (_) {
      $('error').textContent = 'Could not reach the server. Check your connection and try again.';
    } finally { $('save').disabled = false; }
  });
</script>
</body>
</html>
"""
