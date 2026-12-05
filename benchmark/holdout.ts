/**
 * HOLDOUT corpus. Hand-written, synthetic, frozen before any detector code was written
 * (see git history: this file lands in the first commit, before src/).
 * Do not tune detectors against these lines. If you change a label, say so in the commit.
 *
 * Markup: ⟦TYPE|value⟧ marks a labeled span. Everything else is unlabeled text.
 *
 * Label conventions:
 * - PERSON: the name as written, without titles (Dr., Ms.). A lone first name used as a name counts.
 * - ADDRESS: street number through postcode/ZIP when present, including city and state. A city alone is not an address.
 * - PHONE: the number including country code and brackets, not "ext. 12".
 * - API_KEY / PASSWORD in "key = value" form: the value only.
 * - IP_ADDRESS: the address only, not the port.
 * - Synthetic only. Names are invented. Emails use reserved example domains (RFC 2606/6761).
 *   NANP phones use 555-01xx (reserved for fiction); UK numbers use Ofcom drama ranges; AU uses the ACMA fiction range.
 *   SSNs are the two publicly voided numbers (078-05-1120, 219-09-9999). Cards are public test numbers. IBANs are
 *   published documentation examples. IPs are private, documentation (RFC 5737 / RFC 3849) ranges. Keys are random filler
 *   generated at runtime by fake.ts, so no key-shaped literal is committed.
 */
import { fake } from "./fake.ts";

export const HOLDOUT: string[] = [
  // --- plain prompts
  `Summarize this ticket from ⟦PERSON|Rowan Ashby⟧ (⟦EMAIL|rowan.ashby@fernmail.example⟧): he was double charged on order #48213-77.`,
  `Please draft a reply to ⟦PERSON|Priya Shah⟧ about claim CLM-48213. Her callback number is ⟦PHONE|(312) 555-0187⟧.`,
  `Customer ⟦PERSON|Marisol Vega⟧ moved to ⟦ADDRESS|4410 Juniper Hollow Road, Boise, ID 83702⟧ last month.`,
  `Can you check why ⟦PERSON|Kenji Watanabe⟧ can't log in? He says his password is ⟦PASSWORD|Tsunami!2291⟧ and it worked yesterday.`,
  `Spoke with ⟦PERSON|Trevor Lindqvist⟧ this morning; he can't make the Boise appointment and wants Friday instead.`,
  `Re: SSN ⟦SSN|219-09-9999⟧. Applicant asked whether the form can be filed electronically.`,
  `Refund the card ending in 4242 for ⟦PERSON|Siobhan Byrne⟧, full number on file is ⟦CREDIT_CARD|4111 1111 1111 1111⟧.`,
  `Wire the deposit to ⟦IBAN|GB82 WEST 1234 5698 7654 32⟧ and cc ⟦EMAIL|accounts@harbourline.example⟧.`,
  `The vendor's German account is ⟦IBAN|DE89370400440532013000⟧, reference INV-2026-0042.`,
  `Dear ⟦PERSON|Thandiwe Okonkwo⟧, your appointment on May 4 at 10:30 is confirmed.`,
  `Hi ⟦PERSON|Grace⟧, thanks for the update — I'll pass it to the release team.`,
  `Will you review PR 1182 before the 1.24.3 release goes out?`,
  `Our Jordan River trip report is in the shared drive; ignore the Victoria station delay.`,
  `Main Street Coffee closes at 5 on weekdays, so book the 4:15 slot.`,
  `Version 10.4.2.1 of the agent fixed the retry bug; build 2026.11.27 is current.`,
  `Trace id 3f2477c1-9a0b-4c2d-8e1f-6a7b8c9d0e1f was the slow one, commit 6a1c65d.`,
  `UPS tracking 1Z999AA10123456784 shows it left Louisville on 2026-11-24.`,
  `ISBN 978-3-16-148410-0 is the edition we cite; page 214.`,
  `Ship to ⟦PERSON|Dr. Amara Nwosu|Amara Nwosu⟧ at ⟦ADDRESS|77 Larchmont Avenue, Apt 5B, Rye, NY 10580⟧.`,
  `My name is ⟦PERSON|Elif Demir⟧ and my number is ⟦PHONE|+44 7700 900144⟧.`,
  `Contact ⟦PERSON|Lucas Moreau⟧ on ⟦PHONE|+44 20 7946 0958⟧ or ⟦EMAIL|l.moreau@atelier-nord.example⟧.`,
  `Escalate to ⟦PERSON|Ms. Hannah Kowalczyk|Hannah Kowalczyk⟧, extension 2204, she owns billing.`,
  `Patient ⟦PERSON|Diego Alvarez⟧, DOB 03/14/1981, member ID HX-889201, asked about his deductible.`,
  `Our office is at ⟦ADDRESS|1640 Brightwater Parkway, Mountain View, CA 94043⟧ — use the north lobby.`,
  `The meetup is at ⟦ADDRESS|221 Baker Street, London⟧ this year.`,
  `Server ⟦IP_ADDRESS|10.0.12.48⟧ keeps timing out on port 5432; the replica at ⟦IP_ADDRESS|192.168.40.7⟧ is fine.`,
  `Block ⟦IP_ADDRESS|2001:db8:85a3::8a2e:370:7334⟧ at the edge, it's scraping /login.`,
  `Use 127.0.0.1:4317 for the local firewall; nothing external.`,
  `Call me back at ⟦PHONE|415.555.0132⟧ after 6pm Pacific.`,
  `Fax the signed form to ⟦PHONE|1-617-555-0199⟧.`,
  `Order total was $1,284.50 across 3 items; the 30-day window ends 12/27.`,
  `Ticket 555-0100 is a duplicate of 555-0101.`,
  `Please don't include ⟦PERSON|Oluwaseun Adeyemi⟧'s home address ⟦ADDRESS|9 Willow Court, Leeds LS6 2AB⟧ in the summary.`,
  `From: ⟦PERSON|Beatriz Santos⟧ <⟦EMAIL|beatriz@santos-legal.example.com⟧>\nSubject: contract redlines`,
  `Thanks,\n⟦PERSON|Mateo Rossi⟧\nHead of Partnerships`,
  `Regards, ⟦PERSON|Ingrid Halvorsen⟧`,
  `cc ⟦PERSON|Aarav Mehta⟧ and ⟦PERSON|Fatima Zahra⟧ on the incident thread.`,
  `Apple and Amazon both changed their API pricing in October.`,
  `The model hallucinated a meeting with Lincoln in the summary; remove it.`,
  `Card ⟦CREDIT_CARD|5555-5555-5555-4444⟧ was declined twice, then ⟦CREDIT_CARD|378282246310005⟧ went through.`,
  `Customer read out ⟦CREDIT_CARD|6011 1111 1111 1117⟧ over the phone, please mask it in the transcript.`,
  `The number 4111 1111 1111 1112 failed Luhn so it is not a card.`,
  `Employee SSN ⟦SSN|078-05-1120⟧ was entered with a typo; correct is ⟦SSN|219-09-9999⟧.`,
  `Reference 000-12-3456 is a placeholder from the test form, not a real SSN.`,
  `Dutch supplier IBAN ⟦IBAN|NL91 ABNA 0417 1643 00⟧, Spanish one ⟦IBAN|ES91 2100 0418 4502 0005 1332⟧.`,
  `Product code GB12 is out of stock in the UK warehouse.`,
  // --- agent-to-agent and tool payloads
  `@coder the deploy failed: OPENAI_API_KEY=⟦API_KEY|${fake.openai(101)}⟧ is set in the wrong env.`,
  `planner -> researcher: use key ⟦API_KEY|${fake.anthropic(102)}⟧ for the batch, then rotate it.`,
  `aws_access_key_id = ⟦API_KEY|${fake.awsAccessKey(103)}⟧\naws_secret_access_key = ⟦API_KEY|${fake.awsSecret(104)}⟧`,
  `Pushed with token ⟦API_KEY|${fake.github(105)}⟧, revoke it after the release.`,
  `Slack bot token ⟦API_KEY|${fake.slack(106)}⟧ is in the old .env.`,
  `stripe: ⟦API_KEY|${fake.stripe(107)}⟧ — live mode, careful.`,
  `Maps key ⟦API_KEY|${fake.google(108)}⟧ hit quota.`,
  `Authorization: Bearer ⟦API_KEY|${fake.jwt(109)}⟧`,
  `{"tool":"http_get","args":{"url":"https://api.example.com/v2/users","api_key":"⟦API_KEY|${fake.generic(110)}⟧"}}`,
  `{"tool":"send_email","args":{"to":"⟦EMAIL|naomi.fischer@quillworks.example.org⟧","subject":"Your invoice","body":"Hi ⟦PERSON|Naomi⟧, attached."}}`,
  `{"tool_result":{"customer":{"name":"⟦PERSON|Samuel Okafor⟧","phone":"⟦PHONE|+1 646 555 0175⟧","city":"Newark"}}}`,
  `deploy key below, do not paste it anywhere else:\n⟦PRIVATE_KEY|${fake.pem(111)}⟧`,
  `⟦PRIVATE_KEY|${fake.opensshKey(112)}⟧`,
  `DATABASE_URL=postgres://app_user:⟦PASSWORD|xK9#mQ2vLp⟧@db.internal:5432/prod`,
  `db password: ⟦PASSWORD|correct-horse-battery-staple⟧`,
  `The password policy requires 12 characters; passwords are rotated every 90 days.`,
  `Set retry_budget=3 and timeout=30s for the scraper agent.`,
  `The commit sha is 9fceb02d0ae598e95dc970b74767f19372d61af8, rebase onto it.`,
  `sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 matches the artifact.`,
  `UUID 550e8400-e29b-41d4-a716-446655440000 is the tenant id.`,
  `token budget is 4096 tokens per agent per hour.`,
  `monitor -> all: heartbeat ok, 0 errors, p95 412ms.`,
  `reviewer: ⟦PERSON|Chloe Martin⟧ approved, ⟦PERSON|Ben⟧ asked for changes on the auth module.`,
  `scheduler: book 30 min with ⟦PERSON|Yusuf Kaya⟧ (⟦EMAIL|yusuf.kaya@brightpath.example.net⟧) next Tuesday.`,
  `support: user ⟦EMAIL|j.okoro+billing@example.com⟧ reports the export button does nothing.`,
  `support: callback requested by ⟦PERSON|Margaret O'Connell⟧, ⟦PHONE|(617) 555-0143⟧, re: order 99812.`,
  `ops: the office move to ⟦ADDRESS|418 Larkspur Avenue, Suite 3300, New York, NY 10118⟧ is on 1 Dec.`,
  `ops: return the laptop to ⟦ADDRESS|12 Harbour Way, Cork⟧.`,
  `analyst: churn was 4.2% in Q3, up from 3.9%.`,
  `Logs show 172.16.0.300 which isn't a valid address, probably a parser bug.`,
  `Retrying from ⟦IP_ADDRESS|203.0.113.54⟧ worked.`,
  `The SSN field was blank for ⟦PERSON|Jonah Feld⟧; follow up by email at ⟦EMAIL|jfeld@corvid.example⟧.`,
  `Hello ⟦PERSON|Wei Zhang⟧, your verification code is 482913 and expires in 10 minutes.`,
  `The OTP 482913 was used twice; flag the account.`,
  `London office: ⟦PHONE|+44 20 7946 0321⟧; Sydney office: ⟦PHONE|+61 491 570 156⟧.`,
  `Use the staging card ⟦CREDIT_CARD|4000 0000 0000 0002⟧ only in test mode.`,
  `⟦PERSON|Ana⟧ said the Lisbon numbers look off; ⟦PERSON|Rui Costa⟧ will re-run them.`,
  `Spring cleanup: delete branches older than June.`,
  `Mark Twain quotes are banned from the newsletter.`,
  `The invoice for ⟦PERSON|Lena Fischer⟧ goes to ⟦ADDRESS|Kastanienallee 32, 10435 Berlin⟧.`,
  `api_key: "⟦API_KEY|${fake.generic(113)}⟧"`,
  `secret_token=⟦API_KEY|${fake.generic(114)}⟧ # rotate monthly`,
  `export GITHUB_TOKEN=⟦API_KEY|${fake.github(115)}⟧`,
  `The env var GITHUB_TOKEN must be set before running the release script.`,
  `Password reset link sent to ⟦EMAIL|tomas.novak@mail.cz.example⟧.`,
  `New hire ⟦PERSON|Noor Haddad⟧ starts Monday; laptop ships to ⟦ADDRESS|88 Cedar Lane, Austin, TX 78704⟧.`,
];
