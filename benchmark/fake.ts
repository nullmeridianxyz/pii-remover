/** Deterministic fake-secret generator. Every value it makes is random filler, not a real credential. */
export function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const B64 = ALNUM + "+/";

export function fakeChars(seed: number, length: number, alphabet = ALNUM): string {
  const r = rng(seed);
  let out = "";
  for (let i = 0; i < length; i += 1) out += alphabet[Math.floor(r() * alphabet.length)];
  return out;
}

export const fake = {
  openai: (seed: number) => `sk-proj-${fakeChars(seed, 48)}`,
  anthropic: (seed: number) => `sk-ant-api03-${fakeChars(seed, 40)}`,
  awsAccessKey: (seed: number) => `AKIA${fakeChars(seed, 16, UPNUM)}`,
  awsSecret: (seed: number) => fakeChars(seed, 40, B64),
  github: (seed: number) => `ghp_${fakeChars(seed, 36)}`,
  slack: (seed: number) => `xoxb-${fakeChars(seed, 11, "0123456789")}-${fakeChars(seed + 1, 12, "0123456789")}-${fakeChars(seed + 2, 24)}`,
  stripe: (seed: number) => `sk_live_${fakeChars(seed, 24)}`,
  google: (seed: number) => `AIza${fakeChars(seed, 35, ALNUM + "_-")}`,
  jwt: (seed: number) =>
    `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ${fakeChars(seed, 30)}.${fakeChars(seed + 9, 43, ALNUM + "_-")}`,
  generic: (seed: number) => fakeChars(seed, 32, "abcdef0123456789"),
  pem: (seed: number) =>
    `-----BEGIN RSA PRIVATE KEY-----\n${fakeChars(seed, 64, B64)}\n${fakeChars(seed + 1, 64, B64)}\n${fakeChars(seed + 2, 24, B64)}=\n-----END RSA PRIVATE KEY-----`,
  slackApp: (seed: number) => `xapp-1-A${fakeChars(seed, 10, UPNUM)}-${fakeChars(seed + 1, 13, "0123456789")}-${fakeChars(seed + 2, 64, "abcdef0123456789")}`,
  slackWebhook: (seed: number) => `https://hooks.slack.com/services/T${fakeChars(seed, 8, UPNUM)}/B${fakeChars(seed + 1, 8, UPNUM)}/${fakeChars(seed + 2, 24)}`,
  stripeWebhook: (seed: number) => `whsec_${fakeChars(seed, 32)}`,
  gcpOauth: (seed: number) => `ya29.${fakeChars(seed, 60, ALNUM + "_-")}`,
  gcpClientSecret: (seed: number) => `GOCSPX-${fakeChars(seed, 28, ALNUM + "_-")}`,
  npm: (seed: number) => `npm_${fakeChars(seed, 36)}`,
  huggingface: (seed: number) => `hf_${fakeChars(seed, 34, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")}`,
  sendgrid: (seed: number) => `SG.${fakeChars(seed, 22, ALNUM + "_-")}.${fakeChars(seed + 1, 43, ALNUM + "_-")}`,
  openaiSvc: (seed: number) => `sk-svcacct-${fakeChars(seed, 48)}`,
  anthropicAdmin: (seed: number) => `sk-ant-admin01-${fakeChars(seed, 40)}`,
  /** A JWT whose payload does not start with eyJ (e.g. a compact non-object claim set): caught by header validation. */
  jwtOddPayload: (seed: number) =>
    `${Buffer.from('{"alg":"ES256","typ":"JWT"}').toString("base64url")}.${fakeChars(seed, 24, ALNUM + "_-")}.${fakeChars(seed + 3, 86, ALNUM + "_-")}`,
  /** Private key as it appears inside a JSON string (escaped newlines), cut off before its END marker. */
  pemJsonEscapedTruncated: (seed: number) => `-----BEGIN PRIVATE KEY-----\\n${fakeChars(seed, 64, B64)}\\n${fakeChars(seed + 1, 40, B64)}`,
  opensshKey: (seed: number) =>
    `-----BEGIN OPENSSH PRIVATE KEY-----\n${fakeChars(seed, 70, B64)}\n${fakeChars(seed + 1, 40, B64)}\n-----END OPENSSH PRIVATE KEY-----`,
};
