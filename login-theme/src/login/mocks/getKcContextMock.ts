/**
 * Owned from @keycloakify/login-ui 250004.7.2 — `npx keycloakify own --path <this file>
 * --revert` restores it. Owned to give gryt-continue-as.ftl a mock for `npm run pages`.
 */

import { createGetKcContextMock } from "@keycloakify/login-ui/KcContext/getKcContextMock";
import type { KcContextExtension, KcContextExtensionPerPage } from "../KcContext";
import { themeNames, kcEnvDefaults } from "../../kc.gen";

const kcContextExtension: KcContextExtension = {
    themeName: themeNames[0],
    properties: {
        ...kcEnvDefaults
    }
};
const kcContextExtensionPerPage: KcContextExtensionPerPage = {
    "gryt-continue-as.ftl": { grytUsername: "sam@example.com" }
};

export const { getKcContextMock } = createGetKcContextMock({
    kcContextExtension,
    kcContextExtensionPerPage,
    overrides: {},
    overridesPerPage: {}
});
