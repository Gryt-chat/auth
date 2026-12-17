package chat.gryt.keycloak.account;

import jakarta.ws.rs.core.Response;
import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtil;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.TokenUtil;

/**
 * Asks "Continue as this account?" when an app sends prompt=select_account and the browser is already signed in.
 * Keycloak 26 accepts that prompt and ignores it, so the app got a code for whoever was signed in.
 */
public final class ContinueAs implements RequiredActionProvider, RequiredActionFactory {

    public static final String ID = "gryt-continue-as";
    public static final String TEMPLATE = "gryt-continue-as.ftl";
    private static final String ANSWERED = "gryt.continue-as.answered";

    @Override
    public void evaluateTriggers(RequiredActionContext context) {
        AuthenticationSessionModel auth = context.getAuthenticationSession();
        // Triggers run again after this action succeeds, so the note keeps it from asking twice.
        if (AuthenticatorUtil.isSSOAuthentication(auth)
                && TokenUtil.hasPrompt(auth.getClientNote(OIDCLoginProtocol.PROMPT_PARAM), OIDCLoginProtocol.PROMPT_VALUE_SELECT_ACCOUNT)
                && auth.getAuthNote(ANSWERED) == null) {
            auth.addRequiredAction(ID);
        }
    }

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        UserModel user = context.getUser();
        LoginFormsProvider form = context.form().setAttribute("grytUsername", user.getUsername());
        // The gryt realm uses the email as the username, so it would say the same thing twice.
        if (user.getEmail() != null && !user.getEmail().equalsIgnoreCase(user.getUsername())) form.setAttribute("grytEmail", user.getEmail());
        Response page = form.createForm(TEMPLATE);
        context.challenge(page);
    }

    // "Use another account" is url.loginRestartFlowUrl, which logs this browser session out, so a post here means continue.
    @Override
    public void processAction(RequiredActionContext context) {
        context.getAuthenticationSession().setAuthNote(ANSWERED, "true");
        context.success();
    }

    @Override
    public String getDisplayText() {
        return "Confirm the account when an app signs in";
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return this;
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return ID;
    }
}
