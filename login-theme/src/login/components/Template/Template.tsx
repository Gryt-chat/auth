/**
 * Owned from @keycloakify/login-ui 250004.7.2 — `npx keycloakify own --path <this file>
 * --revert` restores it. The kc-* DOM ids stay: they are an interface, not decoration.
 */

import { Alert, Button } from "@gryt/ui";
import { kcSanitize } from "@keycloakify/login-ui/kcSanitize";
import { useSetClassName } from "@keycloakify/login-ui/tools/useSetClassname";
import type { ReactNode } from "react";
import { useEffect } from "react";
import { useI18n } from "../../i18n";
import { OwlMark } from "../OwlMark";
import { ShaderBackground } from "../ShaderBackground/ShaderBackground";
import { useKcContext } from "../../KcContext";
import { useInitializeTemplate } from "./useInitializeTemplate";

/** Keycloak's message types map onto the library's severities one for one. */
const severityByMessageType = {
  error: "error",
  warning: "warning",
  success: "success",
  info: "info",
} as const;

/* The username is the email here, and people sign in on stream. A personal domain identifies someone too. */
function maskEmail(email: string): string {
  const at = email.lastIndexOf("@");
  if (at < 1) return email;
  const name = email.slice(0, at);
  const domain = email.slice(at + 1);
  const dot = domain.lastIndexOf(".");
  return `${name[0]}•••@${domain[0] ?? ""}•••${dot > 0 ? domain.slice(dot) : ""}`;
}

/* Same host as this page, but under KC_HTTP_RELATIVE_PATH, so the prefix is taken off a URL
   Keycloak built rather than guessed. Absolute and root-relative both come out right. */
function endSessionUrl(anyKeycloakUrl: string, realmName: string, clientId: string): string {
  const cut = anyKeycloakUrl.indexOf("/realms/");
  const prefix = cut === -1 ? "" : anyKeycloakUrl.slice(0, cut);
  const url = new URL(
    `${prefix}/realms/${encodeURIComponent(realmName)}/protocol/openid-connect/logout`,
    window.location.origin,
  );
  /* There is no id_token to hint with from here, so Keycloak asks on logout-confirm.ftl,
     which this theme styles. client_id is what gives that page its way back. */
  url.searchParams.set("client_id", clientId);
  return url.toString();
}

export function Template(props: {
  displayInfo?: boolean;
  displayMessage?: boolean;
  displayRequiredFields?: boolean;
  headerNode: ReactNode;
  subtitleNode?: ReactNode;
  iconNode?: ReactNode;
  iconTone?: "info" | "success" | "danger";
  socialProvidersNode?: ReactNode;
  infoNode?: ReactNode;
  documentTitle?: string;
  bodyClassName?: string;
  children: ReactNode;
}) {
  const {
    displayInfo = false,
    displayMessage = true,
    displayRequiredFields = false,
    headerNode,
    subtitleNode,
    iconNode,
    iconTone = "info",
    socialProvidersNode = null,
    infoNode = null,
    documentTitle,
    bodyClassName,
    children,
  } = props;

  const { kcContext } = useKcContext();
  const { msg, msgStr, currentLanguage, enabledLanguages } = useI18n();

  useEffect(() => {
    document.title =
      documentTitle ??
      msgStr("loginTitle", kcContext.realm.displayName || kcContext.realm.name);
  }, []);

  useSetClassName({ qualifiedName: "html", className: "gryt-auth-html" });
  useSetClassName({
    qualifiedName: "body",
    className: bodyClassName ?? "gryt-auth-body",
  });

  const { isReadyToRender } = useInitializeTemplate();

  if (!isReadyToRender) {
    return null;
  }

  // Keycloak shows the account being signed into rather than the page title
  // when re-authenticating, with a link back to start over.
  const showAttemptedUsername =
    kcContext.auth !== undefined &&
    kcContext.auth.showUsername &&
    !kcContext.auth.showResetCredentials;

  const showTryAnotherWay =
    kcContext.auth !== undefined && kcContext.auth.showTryAnotherWayLink;

  return (
    <>
      <ShaderBackground />

      <div className="gryt-auth-layout">
        {/* The brand panel. This is often the first Gryt surface someone
                sees — arriving from an invite link, before they have any idea
                what Gryt is — so it says so. Copy is the site's own, not
                written for this page. */}
        <aside className="gryt-auth-brand">
          <div className="gryt-auth-mark">
            <OwlMark />
            <div className="gryt-auth-mark-text">
              <span className="gryt-auth-wordmark">Gryt</span>
              <span className="gryt-auth-tagline">Voice, text and video chat</span>
            </div>
          </div>

          <div className="gryt-auth-pitch-block">
            <p className="gryt-auth-pitch">Voice, text and video chat.</p>
            <p className="gryt-auth-pitch-sub">Self-hosted and source available.</p>
          </div>

          <ul className="gryt-auth-chips">
            <li>Own your data</li>
            <li>Host your server</li>
            <li>Build your client</li>
          </ul>
        </aside>

        <main className="gryt-auth-main">
          <div className="gryt-auth-shell">
            <header className="gryt-auth-header">
              {enabledLanguages.length > 1 && (
                <nav id="kc-locale" aria-label={msgStr("languages")}>
                  <ul className="gryt-auth-locales">
                    {enabledLanguages.map(({ languageTag, label, href }) => (
                      <li key={languageTag}>
                        <a
                          className="gryt-auth-link"
                          href={href}
                          aria-current={
                            languageTag === currentLanguage.languageTag
                              ? "true"
                              : undefined
                          }
                        >
                          {label}
                        </a>
                      </li>
                    ))}
                  </ul>
                </nav>
              )}

              {showAttemptedUsername ? (
                <div id="kc-username" className="gryt-auth-attempted">
                  <span id="kc-attempted-username">
                    {maskEmail(kcContext.auth!.attemptedUsername)}
                  </span>
                  {/* On login.ftl the name came off a session Keycloak is re-authenticating, so
                      restarting returns the same person. A second factor has none to end yet. */}
                  {kcContext.pageId === "login.ftl" ? (
                    <a
                      id="reset-login"
                      className="gryt-auth-link"
                      href={endSessionUrl(
                        kcContext.url.loginRestartFlowUrl,
                        kcContext.realm.name,
                        kcContext.client.clientId,
                      )}
                    >
                      Sign out of this account
                    </a>
                  ) : (
                    <a
                      id="reset-login"
                      className="gryt-auth-link"
                      href={kcContext.url.loginRestartFlowUrl}
                      aria-label={msgStr("restartLoginTooltip")}
                    >
                      {msg("restartLoginTooltip")}
                    </a>
                  )}
                </div>
              ) : iconNode ? (
                <div className="gryt-auth-titlerow">
                  <span className={`gryt-auth-icon is-${iconTone}`} aria-hidden>
                    {iconNode}
                  </span>
                  <h1 id="kc-page-title" className="gryt-auth-title">
                    {headerNode}
                  </h1>
                </div>
              ) : (
                <h1 id="kc-page-title" className="gryt-auth-title">
                  {headerNode}
                </h1>
              )}

              {subtitleNode && <p className="gryt-auth-subtitle">{subtitleNode}</p>}

              {displayRequiredFields && (
                <p className="gryt-auth-subtitle">
                  <span aria-hidden>*</span> {msg("requiredFields")}
                </p>
              )}
            </header>

            {/* No card. The brand panel is the page's structure, so a Surface
                around the form here would be a box inside a box. */}
            <div id="kc-content">
              <div id="kc-content-wrapper" className="gryt-auth-form">
                {/* App-initiated actions should not warn about completing
                        the action during login. */}
                {displayMessage &&
                  kcContext.message !== undefined &&
                  (kcContext.message.type !== "warning" ||
                    !kcContext.isAppInitiatedAction) && (
                    <Alert
                      severity={severityByMessageType[kcContext.message.type]}
                    >
                      <span
                        dangerouslySetInnerHTML={{
                          __html: kcSanitize(kcContext.message.summary),
                        }}
                      />
                    </Alert>
                  )}

                {children}

                {/* Other ways in. Keycloak decides at runtime whether any exist
                  — passkeys and OTP both surface here — so this whole region
                  comes and goes, and the rule above it belongs to the region
                  rather than sitting on the page waiting for content. */}
                {(showTryAnotherWay || socialProvidersNode !== null) && (
                  <div className="gryt-auth-alternatives">
                    <div className="gryt-auth-or" aria-hidden>
                      {msgStr("grytOr")}
                    </div>

                    {socialProvidersNode}

                    {showTryAnotherWay && (
                      <form
                        id="kc-select-try-another-way-form"
                        action={kcContext.url.loginAction}
                        method="post"
                      >
                        {/* A submit button, not a link that submits a form from
                          an onClick. This posts and navigates, which is what a
                          button means; as an anchor it lied to assistive tech
                          and did nothing without JavaScript. */}
                        <Button
                          type="submit"
                          name="tryAnotherWay"
                          value="on"
                          id="try-another-way"
                          tone="ghost"
                          size="large"
                          className="gryt-auth-quiet"
                        >
                          {msgStr("doTryAnotherWay")}
                        </Button>
                      </form>
                    )}
                  </div>
                )}
              </div>
            </div>

            {displayInfo && (
              <div id="kc-info" className="gryt-auth-footer">
                {infoNode}
              </div>
            )}
          </div>
        </main>
      </div>
    </>
  );
}
