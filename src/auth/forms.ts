import { escape, field, page } from '../http/views.js';
import type { Security } from './security.js';
export const password =
  '<label>Current password<input required type="password" name="password" autocomplete="current-password" maxlength="256"></label>';
export const fresh =
  '<label>New password<input required type="password" name="fresh" autocomplete="new-password" minlength="16" maxlength="256"></label><small>Use 16–256 characters.</small><label>Repeat password<input required type="password" name="repeat" autocomplete="new-password" minlength="16" maxlength="256"></label>';
export const factor =
  '<label>Authenticator or backup code<input name="otp" type="text" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" required maxlength="24"></label>';
export const proof =
  '<label>Email verification code<input required name="proof" inputmode="numeric" pattern="[0-9]{8}" autocomplete="one-time-code"></label>';
export function securityPage(sec: Security, csrf: string) {
  const auth = password + (sec.enabled ? factor : '');
  const form = (action: string, body: string, button: string) =>
    `<form method="post" action="/security/${action}">${field(csrf)}${body}<button>${button}</button></form>`;
  return page(
    `<h1>Security</h1><p>Manage your Perch owner account. Changes here do not change your VPS password.</p>
 <section><div class="row"><h2>Authenticator</h2><span class="tag ${sec.enabled ? 'ok' : ''}">${sec.enabled ? 'On' : 'Off'}</span></div>
 ${sec.enabled ? `<p>Enter a fresh code when you sign in. You have ${sec.remaining} single-use backup codes left.</p><details><summary>Disable authenticator</summary>${form('disable', auth, 'Disable and sign out')}</details>` : `<p>Use an app like Google Authenticator, Microsoft Authenticator or 1Password.</p><details><summary>Set up authenticator</summary>${form('setup', auth, 'Show pairing code')}</details>`}</section>
 <section><div class="row"><h2>Recovery email</h2><span class="tag ${sec.email ? 'ok' : ''}">${sec.email ? 'Verified' : 'Off'}</span></div>
 ${sec.email ? `<p>${escape(sec.email.email)}</p><details><summary>Remove recovery address</summary>${form('remove', auth, 'Remove and sign out')}</details>` : `<p>Receive password reset codes at a verified address. Your authenticator stays required if enabled.</p>`}
 <details><summary>${sec.email ? 'Replace' : 'Verify'} recovery email</summary><p>Use a dedicated sending-only Resend key for your verified sender domain. Perch stores it encrypted on this server.</p>
 ${form('email', `<label>Recovery inbox<input required type="email" name="email" autocomplete="email"></label><label>From address on your verified domain<input required type="email" name="from" autocomplete="off"></label><label>Resend sending key<input required name="key" type="password" autocomplete="off"></label>` + auth, 'Send verification code')}</details></section>
 <section><h2>Password</h2><p>Changing your password signs out all dashboard sessions. Manage MCP access separately under Clients.</p><details><summary>Change password</summary>${form('password', auth + fresh, 'Change and sign out')}</details></section>
 <section><h2>Other sessions</h2>${form('sessions', auth, 'Sign out all browsers')}</section>`,
    'security',
    csrf,
  );
}
