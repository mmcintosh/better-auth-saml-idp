// A host's `databaseHooks.verification.create.before` can return false. createVerificationValue then
// resolves to null without an error, and the plugin took that as written: a signed-out user was
// sent to sign in and came back to PENDING_REQUEST_NOT_FOUND, and a Single Logout hop was sent with
// state that wasn't there, so the logout never finished. A refused write now fails where it
// happens; in Single Logout that SP isn't asked and the originator is told PartialLogout.
import { createPrivateKey } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { describe, expect, inject, it } from "vitest";
import { redirectBindingUrl } from "../../src/saml/logout";
import { decodeAuthnRequest, parseRedirectQuery } from "../../src/saml/request";
import { SP_ACS, SP_ENTITY_ID } from "../support/config";
import { AUTH_BASE, createHost } from "../support/host";
import { authnRequestXml, Browser, readAutoPost, redirectUrl, SSO_URL } from "../support/sp";

const keys = inject("keys");
const SLO = `${AUTH_BASE}/saml2/idp/slo`;
const A = { id: "sp-a", entityId: SP_ENTITY_ID, acs: SP_ACS, slo: "https://sp.test/slo" };
const B = { id: "sp-b", entityId: "https://b.test/sp", acs: "https://b.test/acs", slo: "https://b.test/slo" };
const spSigning = (pem: string) => ({ signatureAlgorithm: "rsa-sha256", digestAlgorithm: "sha256", keyObject: createPrivateKey(pem), certificate: "" }) as any;
const iso = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

/** Refuses every verification value whose identifier starts with `prefix`, as a host's hook might. */
const refusing = (prefix: string) => ({
  databaseHooks: { verification: { create: { before: async (v: { identifier: string }) => (v.identifier.startsWith(prefix) ? false : undefined) } } },
});

async function signIn(browser: Browser, sp: { entityId: string; acs: string }) {
  const url = `${SSO_URL}?SAMLRequest=${encodeURIComponent(Buffer.from(deflateRawSync(authnRequestXml({ issuer: sp.entityId, acsUrl: sp.acs }).xml)).toString("base64"))}`;
  const form = await readAutoPost(await browser.fetch(url));
  return { nameId: /<saml:NameID [^>]*>([^<]+)</.exec(form.xml)![1]!, sessionIndex: /SessionIndex="([^"]+)"/.exec(form.xml)![1]! };
}

describe("a verification write refused by a hook", () => {
  it("sign-in: the request fails at once instead of sending the user to sign in for a request that wasn't stored", async () => {
    const { auth } = await createHost({
      saml: { serviceProviders: [{ id: "test-sp", entityId: SP_ENTITY_ID, acsUrls: [SP_ACS] }] },
      auth: refusing("saml-idp:pending:"),
    });
    const browser = new Browser(auth); // signed out, so the request must be parked
    const res = await browser.fetch(await redirectUrl(authnRequestXml().xml));
    expect(res.status).toBe(500);
    expect(res.headers.get("location")).toBeNull();
  });

  it("Single Logout: the next SP isn't sent a LogoutRequest whose state wasn't stored, and the originator is told PartialLogout", async () => {
    const { auth } = await createHost({
      saml: {
        singleLogout: { enabled: true },
        serviceProviders: [
          { id: A.id, entityId: A.entityId, acsUrls: [A.acs], spCertificates: keys.sp.certificate, singleLogoutService: { url: A.slo } },
          { id: B.id, entityId: B.entityId, acsUrls: [B.acs], singleLogoutService: { url: B.slo } },
        ],
      },
      auth: refusing("saml-idp-logout:"),
    });
    const browser = new Browser(auth);
    await browser.signUp();
    const a = await signIn(browser, A);
    await signIn(browser, B);
    const xml =
      `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr${Date.now().toString(36)}" Version="2.0" IssueInstant="${iso()}" Destination="${SLO}">` +
      `<saml:Issuer>${A.entityId}</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${a.nameId}</saml:NameID>` +
      `<samlp:SessionIndex>${a.sessionIndex}</samlp:SessionIndex></samlp:LogoutRequest>`;
    const res = await browser.fetch(redirectBindingUrl(SLO, "SAMLRequest", xml, "rs", spSigning(keys.sp.privateKey)));
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("location")!);
    expect(`${loc.origin}${loc.pathname}`).toBe(A.slo);
    const reply = await decodeAuthnRequest(parseRedirectQuery(loc.search.slice(1), "SAMLResponse"));
    expect(reply).toContain("urn:oasis:names:tc:SAML:2.0:status:PartialLogout");
  });
});
