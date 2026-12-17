<#-- Only shown when the login theme has no page of its own for this. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        Continue as ${grytUsername}?
    <#elseif section = "form">
        <form id="gryt-continue-as" action="${url.loginAction}" method="post">
            <#if grytEmail??><p>${grytEmail}</p></#if>
            <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}" name="continue" type="submit" value="Continue"/>
        </form>
        <p><a id="gryt-use-another-account" href="${url.loginRestartFlowUrl}">Use another account</a></p>
    </#if>
</@layout.registrationLayout>
