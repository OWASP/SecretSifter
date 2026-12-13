package com.secretscanner;

import burp.api.montoya.logging.Logging;
import org.junit.jupiter.api.Test;
import java.io.PrintStream;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for the 2026-12 false-positive sweep: path/module values under *Key keys,
 * route/policy enum constants under password-family keys. Noise must be suppressed; the
 * genuine-secret and intentional-Azure-recon findings must survive.
 */
public class NoiseRegressionTest {

    private static final Logging NOOP_LOG = new Logging() {
        @Override public PrintStream output()                              { return System.out; }
        @Override public PrintStream error()                               { return System.err; }
        @Override public void logToOutput(String message)                  {}
        @Override public void logToOutput(Object message)                  {}
        @Override public void logToError(String message)                   {}
        @Override public void logToError(String message, Throwable cause)  {}
        @Override public void logToError(Throwable cause)                  {}
        @Override public void raiseDebugEvent(String message)              {}
        @Override public void raiseInfoEvent(String message)               {}
        @Override public void raiseErrorEvent(String message)              {}
        @Override public void raiseCriticalEvent(String message)           {}
    };

    private List<SecretFinding> scan(String body) {
        ScanSettings s = new ScanSettings();
        s.setTier(ScanSettings.ScanTier.FULL);
        s.setPiiEnabled(true);
        SecretScanner sc = new SecretScanner(s, NOOP_LOG);
        return sc.scanText(body, "application/javascript", "https://example.com/main.js");
    }

    private boolean hasType(List<SecretFinding> f, String type) {
        return f.stream().anyMatch(x -> type.equals(x.ruleId()));
    }
    private boolean hasValue(List<SecretFinding> f, String val) {
        return f.stream().anyMatch(x -> val.equals(x.matchedValue()));
    }

    // ---- NOISE: must be suppressed ----

    @Test void moduleSpecifierShareKey_suppressed() {
        var f = scan("rsion:!0,eager:!1,layer:void 0,shareKey:\"@acme/ui-components/icon\"},80003:{}");
        assertFalse(hasValue(f, "@acme/ui-components/icon"), "npm scoped module specifier must not be a finding");
    }
    @Test void angularModuleShareKey_suppressed() {
        var f = scan("layer:void 0,shareKey:\"@angular/platform-browser/animations/async\"},59302:{}");
        assertFalse(hasValue(f, "@angular/platform-browser/animations/async"));
    }
    @Test void relativeSvgIconKey_suppressed() {
        var f = scan("{levelName:ce.TIERRA,iconKey:\"../../../assets/images/agent/earth.svg\",iconKeySm:\"x\"}");
        assertFalse(hasValue(f, "../../../assets/images/agent/earth.svg"));
    }
    @Test void cryptoJsAssetPath_suppressed() {
        var f = scan("<!-- decrypt secret key --> <script src=\"lib/crypto/crypto-js.js\"></script>");
        assertFalse(hasValue(f, "lib/crypto/crypto-js.js"), "asset path must not fire even with crypto context nearby");
    }
    @Test void changePasswordRouteSlug_suppressed() {
        var f = scan("BOARD:\"user-dashboard\",CHANGE_PASSWORD:\"change-password\",FORGET_PASSWORD:\"forget-password\"}");
        assertFalse(hasValue(f, "change-password"));
        assertFalse(hasValue(f, "forget-password"));
    }
    @Test void b2cPolicyName_suppressed() {
        var f = scan("signUp:\"B2C_1A_SignUpCICA\",resetPassword:\"B2C_1A_RESETPASSWORDCICA\"}");
        assertFalse(hasValue(f, "B2C_1A_RESETPASSWORDCICA"));
        assertFalse(hasValue(f, "B2C_1A_SignUpCICA"));
    }
    @Test void dottedConfigId_suppressed() {
        var f = scan("return n.CHANGE_PASSWORD_IMAGE=\"change.password.image.id\",n.X=\"y\"");
        assertFalse(hasValue(f, "change.password.image.id"));
    }

    @Test void zaiRequestIdCollision_suppressed() {
        // App Insights request-id has the exact {32hex}.{16hex} shape of a Z.ai key, no "zai" context.
        var f = scan("sec-ch-ua-mobile: ?0 request-id: |57e4d92cea46459c84b395f586418661.732df4d52b534986 country:");
        assertFalse(hasValue(f, "57e4d92cea46459c84b395f586418661.732df4d52b534986"),
                "App Insights request-id must not be flagged as a Z.ai key");
    }
    @Test void basicAuthBeepBoop_suppressed() {
        var f = scan("headers.common.Authorization = 'Basic YmVlcDpib29w';");
        assertFalse(hasValue(f, "YmVlcDpib29w"), "angular.js doc-example beep:boop must not fire");
    }

    // ---- TRUE POSITIVES: must survive ----

    @Test void zaiKeyWithContext_detected() {
        // Same shape but with a real Z.ai context keyword present -> rule should run and match.
        var f = scan("const ZAI_API_KEY=\"57e4d92cea46459c84b395f586418661.732df4d52b534986\";");
        assertTrue(hasValue(f, "57e4d92cea46459c84b395f586418661.732df4d52b534986"),
                "a Z.ai key with provider context must still fire");
    }

    @Test void firebaseGoogleKey_detected() {
        var f = scan("firebaseConfig:{apiKey:\"AIzaSyDl29tnxee1jtKev8DuBwLt6X-IqTUAjgk\",authDomain:\"x\"}");
        assertTrue(hasValue(f, "AIzaSyDl29tnxee1jtKev8DuBwLt6X-IqTUAjgk"), "Google/Firebase API key must still fire");
    }
    @Test void realPassword_detected() {
        var f = scan("dbConfig:{password:\"Hunter2!Prod$9xK\",host:\"db\"}");
        assertTrue(hasValue(f, "Hunter2!Prod$9xK"), "a genuine password value must still fire");
    }
    @Test void azureClientIdRecon_kept() {
        var f = scan("msalConfig:{auth:{clientId:\"b3d1e51e-c5a7-4372-8c6a-49875de77e83\",authority:\"x\"}}");
        assertTrue(hasValue(f, "b3d1e51e-c5a7-4372-8c6a-49875de77e83"), "Azure clientId recon finding must be kept");
    }
    @Test void realHighEntropyApiKey_detected() {
        var f = scan("config:{apiKey:\"xK9mP2qR7tLwZ4vB8nC3jD6fG1hA5sE0\",env:\"prod\"}");
        assertTrue(hasValue(f, "xK9mP2qR7tLwZ4vB8nC3jD6fG1hA5sE0"),
                "a genuine high-entropy token under apiKey must still fire");
    }

    // ---- NEW FP families from the 2026-12-10 1.8.3 production-bundle sweep ----

    @Test void jsLiteralPassword_suppressed() {
        // PDF.js minified "password=void 0" satisfies the ADO.NET key=value;password= shape.
        var f = scan("nameddest=void 0;pagemode=void 0;password=void 0;zoom=void 0;");
        assertFalse(hasValue(f, "void 0"), "JS literal void 0 is not a password");
    }
    @Test void webpackChunkHash_suppressed() {
        var f = scan("{\"libs_studio-widgets_src_lib_widgets_registration_reset-password-c\":\"cd13b69d1408bbe0\"}");
        assertFalse(hasValue(f, "cd13b69d1408bbe0"), "webpack/Nx chunk-hash map value is not a secret");
    }
    @Test void salesforceRecordId_suppressed() {
        var f = scan("{userId:\"0052s000000MypZAAS\",accountId:\"0012s00000AbCdEAAX\"}");
        assertFalse(hasValue(f, "0052s000000MypZAAS"), "Salesforce record id is not a secret");
    }
    @Test void anonymousVisitorId_suppressed() {
        var f = scan("{visitorId:\"3340-f1de-03d5-5f2e-8be6-072f-01b4-3be9\",event:\"pv\"}");
        assertFalse(hasValue(f, "3340-f1de-03d5-5f2e-8be6-072f-01b4-3be9"), "session-replay visitor id is not a secret");
    }
    @Test void azureAdErrorCode_suppressed() {
        var f = scan("{error:\"AADB2C90118\",message:\"The user has forgotten their password.\"}");
        assertFalse(hasValue(f, "AADB2C90118"), "Azure AD B2C error code is not a secret");
    }
    @Test void correlationHeaderId_suppressed() {
        var f = scan("x-ms-client-request-id: 8f1c2a4e-9b3d-4e6f-8a1b-2c3d4e5f6a7b x-correlation-id: 57e4d92c");
        assertFalse(hasValue(f, "8f1c2a4e-9b3d-4e6f-8a1b-2c3d4e5f6a7b"), "correlation request-id header is not a secret");
    }
    @Test void alphabetRunPlaceholder_suppressed() {
        var f = scan("{subscriptionKey:\"abcdefghijklmnopqrstuvwxyz012345\",region:\"westus\"}");
        assertFalse(hasValue(f, "abcdefghijklmnopqrstuvwxyz012345"), "alphabet-run sample key is a placeholder");
    }

    // ---- unit guards (new nonSecretShape / isPasswordUiKey API) ----
    @Test void nonSecretShapeUnit() {
        assertNotNull(SecretScanner.nonSecretShape("@angular/core"));
        assertNotNull(SecretScanner.nonSecretShape("../x/y/z.svg"));
        assertNotNull(SecretScanner.nonSecretShape("lib/crypto/crypto-js.js"));
        assertNotNull(SecretScanner.nonSecretShape("change.password.image.id"));
        assertNotNull(SecretScanner.nonSecretShape("AADB2C90118"));
        assertNull(SecretScanner.nonSecretShape("xK9mP2qR7tLwZ4vB8nC3jD6fG1hA5sE0"));
        assertNull(SecretScanner.nonSecretShape("AIzaSyDl29tnxee1jtKev8DuBwLt6X-IqTUAjgk"));
        assertNull(SecretScanner.nonSecretShape("Hunter2!Prod"));
    }
    @Test void passwordUiKeyUnit() {
        assertTrue(SecretScanner.isPasswordUiKey("CHANGE_PASSWORD"));
        assertTrue(SecretScanner.isPasswordUiKey("resetPassword"));
        assertTrue(SecretScanner.isPasswordUiKey("CHANGE_PASSWORD_IMAGE"));
        assertFalse(SecretScanner.isPasswordUiKey("password"), "a plain password key must still be lenient");
        assertFalse(SecretScanner.isPasswordUiKey("dbPassword"), "dbPassword must still be a real password key");
    }
}
