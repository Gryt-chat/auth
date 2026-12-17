package chat.gryt.keycloak.pairing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import chat.gryt.keycloak.account.ContinueAs;
import chat.gryt.keycloak.pairing.TestKeycloak.Resp;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;

/** prompt=select_account on a signed-in browser, with the action registered the way bootstrap does it. */
class ContinueAsIT {

    private static final String PASSWORD = "correct horse battery staple";
    private static final Pattern ANOTHER = Pattern.compile("id=\"gryt-use-another-account\" href=\"([^\"]+)\"");

    private static TestKeycloak kc;
    private static Oidc oidc;

    @BeforeAll
    static void start() throws Exception {
        kc = new TestKeycloak();
        kc.createRealm();
        kc.admin("POST", "/" + TestKeycloak.REALM + "/authentication/register-required-action",
                Map.of("providerId", ContinueAs.ID, "name", "Continue as"));
        oidc = new Oidc(kc);
    }

    @AfterAll
    static void stop() {
        if (kc != null) kc.close();
    }

    private static Map<String, String> signedIn(TestInfo info) {
        String name = info.getTestMethod().orElseThrow().getName().toLowerCase();
        kc.createUser(name, PASSWORD);
        Map<String, String> cookies = new HashMap<>();
        assertTrue(oidc.signIn(cookies, PairingResource.CLIENT_ID, name, PASSWORD).startsWith(Oidc.REDIRECT));
        return cookies;
    }

    private static boolean backToApp(Resp r) {
        String location = r.header("Location");
        return r.status() == 302 && location != null && location.startsWith(Oidc.REDIRECT) && location.contains("code=");
    }

    @Test
    void withoutThePromptItSignsStraightIn(TestInfo info) {
        Map<String, String> cookies = signedIn(info);
        assertTrue(backToApp(oidc.authorize(cookies, PairingResource.CLIENT_ID, null)));
    }

    @Test
    void continueSignsInAsThatAccount(TestInfo info) {
        Map<String, String> cookies = signedIn(info);
        Resp ask = oidc.authorize(cookies, PairingResource.CLIENT_ID, "select_account");
        assertEquals(200, ask.status(), ask.body());
        assertTrue(ask.body().contains("continueassignsinasthataccount@example.test"), ask.body());

        Resp done = oidc.withCookies(cookies, "POST", Oidc.formAction(ask), Map.of("continue", "Continue"));
        assertTrue(backToApp(done), done.status() + " " + done.header("Location"));
    }

    @Test
    void anotherAccountSignsTheBrowserOut(TestInfo info) {
        Map<String, String> cookies = signedIn(info);
        Resp ask = oidc.authorize(cookies, PairingResource.CLIENT_ID, "select_account");
        Matcher m = ANOTHER.matcher(ask.body());
        assertTrue(m.find(), ask.body());

        Resp restart = oidc.withCookies(cookies, "GET", m.group(1).replace("&amp;", "&"), null);
        assertEquals(302, restart.status(), restart.body());
        Resp login = oidc.withCookies(cookies, "GET", restart.header("Location"), null);
        assertEquals(200, login.status(), login.body());
        assertTrue(login.body().contains("name=\"password\""), login.body());

        Resp again = oidc.authorize(new HashMap<>(cookies), PairingResource.CLIENT_ID, null);
        assertFalse(backToApp(again), "the old browser session still signs in");
    }
}
