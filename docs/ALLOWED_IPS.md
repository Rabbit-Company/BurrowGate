# Allowed IP addresses

Dashboard accounts and access-list members can be limited to signing in from a list of IP addresses and ranges. If you always work from places with a static IP address, such as your home and your office, this blocks sign-in from everywhere else even when someone knows the password.

The list only applies to signing in. Password sign-in and single sign-on from any other address are refused. Sessions that are already signed in stay signed in, and API tokens keep working.

A list holds up to 50 entries. Each entry is a single address such as `203.0.113.7` or `2001:db8::1`, or a range such as `203.0.113.0/24` or `2001:db8::/48`. Ranges that cover every address, such as `0.0.0.0/0`, are refused. An empty list allows sign-in from anywhere.

## Your dashboard account

1. Open **Account** from the dashboard header.
2. In **Allowed IP addresses**, press **Add my current IP**.
3. To add another place, enter its address or range and press **Add**.
4. Enter your **Current password** and press **Save allowed IP addresses**.

The list must include the address you are using now, so you cannot lock yourself out while saving. Accounts created by single sign-on have no BurrowGate password, so they save without one.

To allow sign-in from anywhere again, remove every address and save the empty list.

A refused password sign-in shows the same message as a wrong password, so the page does not reveal whether the password was right. The attempt counts towards the per-address limit on failed logins, and BurrowGate logs a warning with the address and whether the password was correct. A refused single sign-on says that sign-in is not allowed from this IP address, because the identity provider has already confirmed who you are.

## When you are locked out

Another administrator can open **Users** and press **Clear allowed IPs** next to your account.

If no other administrator can sign in, set `BG_ADMIN_ALLOWLIST_RESET` to your username and restart BurrowGate. At startup it clears that user's list and writes an audit entry to the log. Remove the variable afterwards, because every restart clears the list again while it is set. In a high-availability cluster, set it on any one server. The list is cleared once that server reaches the leader.

## Access-list members

Members have no account page of their own, so an administrator sets their list in the site's **Access List** tab. Enter one address or range per line in **Allowed IP addresses** on the member's row and press **Save**. Members are shared between sites, so the list applies on every site the member is assigned to.

## Which address BurrowGate sees

The check uses the same client address as everything else in BurrowGate. For the dashboard that address comes from `BG_PROXY_PRESET`, and for access-list sign-in it comes from the site's **Client IP source**. If BurrowGate sits behind a proxy such as Cloudflare and these are left on `direct`, every visitor appears to come from the proxy's address. Set them to match the proxy before you rely on an allowlist. The `cloudflare` preset only trusts the forwarded address when the connection really comes from Cloudflare, so direct connections keep working.
