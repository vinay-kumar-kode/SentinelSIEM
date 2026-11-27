'use strict';
(function () {
  const form = document.getElementById('loginForm');
  const err = document.getElementById('loginErr');
  const btn = document.getElementById('loginBtn');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = '';
    const username = document.getElementById('username').value.trim();
    const password = document.getElementById('password').value;
    if (!username || !password) { err.textContent = 'Enter your username and password.'; return; }
    btn.disabled = true;
    btn.textContent = 'Signing in…';
    try {
      const r = await fetch('/api/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.ok) { window.location.replace('/'); return; }
      err.textContent = d.error || 'Login failed.';
    } catch (ex) {
      err.textContent = 'Cannot reach the SentinelSIEM server.';
    }
    btn.disabled = false;
    btn.textContent = 'Log in';
  });
})();
