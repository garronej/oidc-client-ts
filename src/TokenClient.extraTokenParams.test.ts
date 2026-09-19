import { MetadataService } from "./MetadataService";
import { OidcClientSettingsStore } from "./OidcClientSettings";
import { TokenClient } from "./TokenClient";

describe.each(["exchangeCode", "exchangeRefreshToken"] as const)("%s extraTokenParams", exchange => {
    it.each(["client_secret_post", "client_secret_basic"] as const)("should serialize repeated values with %s", async client_authentication => {
        const settings = new OidcClientSettingsStore({
            authority: "https://authority.example",
            client_id: "client_id",
            client_secret: "client_secret",
            redirect_uri: "https://app.example/callback",
            stateUrlParamValue: "state",
            client_authentication,
        });
        const metadataService = new MetadataService(settings);
        jest.spyOn(metadataService, "getTokenEndpoint").mockResolvedValue("https://authority.example/token");
        const subject = new TokenClient(settings, metadataService);
        const postFormMock = jest.spyOn(subject["_jsonService"], "postForm").mockResolvedValue({});
        const extraTokenParams: Record<string, string | string[]> = {
            resource: ["https://api.example/a", "https://api.example/b"],
            custom: ["a b", "a+b", "a&b=c", "", "a b"],
            audience: "single",
            empty: [],
        };

        if (exchange === "exchangeCode") {
            await subject.exchangeCode({ code: "code", code_verifier: "verifier", ...extraTokenParams });
        } else {
            await subject.exchangeRefreshToken({ refresh_token: "refresh_token", ...extraTokenParams });
        }

        expect(postFormMock).toHaveBeenCalledTimes(1);
        const { body } = postFormMock.mock.calls[0][1];
        const params = new URLSearchParams(body.toString());
        expect(params.getAll("resource")).toEqual(extraTokenParams.resource);
        expect(params.getAll("custom")).toEqual(extraTokenParams.custom);
        expect(params.getAll("audience")).toEqual(["single"]);
        expect(params.has("empty")).toBe(false);
        expect(params.get("grant_type")).toBe(exchange === "exchangeCode" ? "authorization_code" : "refresh_token");
        if (exchange === "exchangeCode") {
            expect(params.get("code")).toBe("code");
            expect(params.get("code_verifier")).toBe("verifier");
            expect(params.get("redirect_uri")).toBe(settings.redirect_uri);
        } else {
            expect(params.get("refresh_token")).toBe("refresh_token");
        }
        if (client_authentication === "client_secret_post") {
            expect(params.get("client_id")).toBe("client_id");
            expect(params.get("client_secret")).toBe("client_secret");
        } else {
            expect(params.has("client_secret")).toBe(false);
            expect(postFormMock.mock.calls[0][1].basicAuth).toBeDefined();
        }
    });
});
