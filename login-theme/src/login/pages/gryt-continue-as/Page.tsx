/** Shown by the gryt-continue-as required action in keycloak-pairing when an app sends prompt=select_account. */

import { Button } from "@gryt/ui";
import { assert } from "tsafe/assert";
import { useKcContext } from "../../KcContext";
import { useI18n } from "../../i18n";
import { Template } from "../../components/Template";

export function Page() {
    const { kcContext } = useKcContext();
    assert(kcContext.pageId === "gryt-continue-as.ftl");

    const { url, grytUsername, grytEmail } = kcContext;
    const { msgStr } = useI18n();

    return (
        <Template headerNode={msgStr("grytContinueAs", grytUsername)} subtitleNode={grytEmail}>
            <form id="gryt-continue-as" action={url.loginAction} method="post" className="gryt-auth-form">
                <div id="kc-form-buttons" className="gryt-auth-actions">
                    <Button name="continue" type="submit" size="large">
                        {msgStr("grytContinue")}
                    </Button>
                </div>
            </form>
            <div className="gryt-auth-footer">
                <a id="gryt-use-another-account" className="gryt-auth-link" href={url.loginRestartFlowUrl}>
                    {msgStr("grytUseAnotherAccount")}
                </a>
            </div>
        </Template>
    );
}
