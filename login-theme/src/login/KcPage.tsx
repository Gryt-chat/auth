/**
 * Owned from @keycloakify/login-ui 250004.7.2 — `npx keycloakify own --path <this file>
 * --revert` restores it. Owned to route gryt-continue-as.ftl, a page PageIndex doesn't know.
 */

import { lazy, Suspense, type ReactNode } from "react";
import { assert } from "tsafe/assert";
import { KcClsxProvider } from "@keycloakify/login-ui/useKcClsx";
import { type KcContext, KcContextProvider } from "./KcContext";
import { I18nProvider } from "./i18n";
import { useExclusiveAppInstanceEffect } from "@keycloakify/login-ui/tools/useExclusiveAppInstanceEffect";
import { useStyleLevelCustomization } from "./styleLevelCustomization";
import { PageIndex } from "./pages/PageIndex";

const ContinueAs = lazy(() => import("./pages/gryt-continue-as/Page").then(m => ({ default: m.Page })));

export default function KcPage(props: { kcContext: KcContext }) {
    const { kcContext } = props;

    return (
        <KcContextProvider kcContext={kcContext}>
            <I18nProvider kcContext={kcContext}>
                <StyleLevelCustomization>
                    {kcContext.pageId === "gryt-continue-as.ftl" ? (
                        <Suspense>
                            <ContinueAs />
                        </Suspense>
                    ) : (
                        <PageIndex />
                    )}
                </StyleLevelCustomization>
            </I18nProvider>
        </KcContextProvider>
    );
}

function StyleLevelCustomization(props: { children: ReactNode }) {
    const { children } = props;

    const { doUseDefaultCss, classes, loadCustomStylesheet, Provider } = useStyleLevelCustomization();

    useExclusiveAppInstanceEffect({
        effectId: "loadCustomStylesheet",
        isEnabled: loadCustomStylesheet !== undefined,
        effect: () => {
            assert(loadCustomStylesheet !== undefined);
            loadCustomStylesheet();
        }
    });

    return (
        <KcClsxProvider doUseDefaultCss={doUseDefaultCss} classes={classes}>
            {Provider === undefined ? children : <Provider>{children}</Provider>}
        </KcClsxProvider>
    );
}
