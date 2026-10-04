import { OidcClient } from "./OidcClient";
import { RefreshState } from "./RefreshState";
import { JsonService } from "./JsonService";
import type { DPoPStore } from "./DPoPStore";
import { ErrorDPoPNonce } from "./errors/ErrorDPoPNonce";

describe("OidcClient refresh request scope", () => {
    const settings = {
        authority: "https://sts.example",
        client_id: "client",
        redirect_uri: "https://app.example/callback",
        stateUrlParamValue: "state",
        scope: "openid profile can-access-vault",
        metadata: { token_endpoint: "https://sts.example/token" },
    };
    const state = new RefreshState({
        refresh_token: "refresh_token",
        session_state: "session_state",
        scope: "openid profile",
        profile: { sub: "sub" },
    });

    afterEach(() => {
        jest.restoreAllMocks();
    });

    it.each([undefined, "openid profile email"])("omits scope when the response scope is %s", async (responseScope) => {
        const subject = new OidcClient(settings);
        const tokenResponse = {
            access_token: "new_access_token",
            refresh_token: "new_refresh_token",
            ...(responseScope === undefined ? {} : { scope: responseScope }),
        };
        const postForm = jest.spyOn(JsonService.prototype, "postForm").mockResolvedValue(tokenResponse);

        const response = await subject.useRefreshToken({ state });

        const body = postForm.mock.calls[0][1].body;
        expect(body.has("scope")).toBe(false);
        expect(Object.fromEntries(body)).toEqual({
            grant_type: "refresh_token",
            refresh_token: "refresh_token",
            client_id: "client",
        });
        expect(response.scope).toBe(responseScope ?? state.scope);
        expect(response.session_state).toBe(state.session_state);
        expect(response.profile).toEqual(state.profile);
        expect(response.__oidc_spa_tokenResponse).toBe(tokenResponse);
        expect(response.__oidc_spa_localTimeWhenTokenIssued).toEqual(expect.any(Number));

        // A rotated refresh token must not cause the next request to replay the returned scope either.
        await subject.useRefreshToken({
            state: new RefreshState({ ...state, refresh_token: response.refresh_token!, scope: response.scope }),
        });
        expect(postForm.mock.calls[1][1].body.has("scope")).toBe(false);
        expect(postForm.mock.calls[1][1].body.get("refresh_token")).toBe("new_refresh_token");
    });

    it("preserves an explicitly supplied scope and uses it when the response omits scope", async () => {
        const subject = new OidcClient(settings);
        const postForm = jest.spyOn(JsonService.prototype, "postForm").mockResolvedValue({ access_token: "new_access_token" });

        const response = await subject.useRefreshToken({ state, extraTokenParams: { scope: "openid" } });

        expect(postForm.mock.calls[0][1].body.get("scope")).toBe("openid");
        expect(response.scope).toBe("openid");
    });

    it("preserves the existing explicit refresh scope restriction", async () => {
        const subject = new OidcClient({ ...settings, refreshTokenAllowedScope: "openid" });
        const postForm = jest.spyOn(JsonService.prototype, "postForm").mockResolvedValue({ access_token: "new_access_token" });

        const response = await subject.useRefreshToken({ state });

        expect(postForm.mock.calls[0][1].body.get("scope")).toBe("openid");
        expect(response.scope).toBe("openid");
    });

    it.each([undefined, "openid"])("preserves scope omission or explicit scope (%s) on a DPoP nonce retry", async (scope) => {
        const store: DPoPStore = {
            set: jest.fn(),
            get: jest.fn(),
            remove: jest.fn(),
            getAllKeys: jest.fn(),
        };
        const subject = new OidcClient({ ...settings, dpop: { store } });
        const getDpopProof = jest.spyOn(subject, "getDpopProof")
            .mockResolvedValueOnce("initial_proof")
            .mockResolvedValueOnce("nonce_proof");
        const postForm = jest.spyOn(JsonService.prototype, "postForm")
            .mockRejectedValueOnce(new ErrorDPoPNonce("nonce"))
            .mockResolvedValueOnce({ access_token: "new_access_token" });

        await subject.useRefreshToken({ state, extraTokenParams: scope === undefined ? undefined : { scope } });

        expect(postForm).toHaveBeenCalledTimes(2);
        for (const [, { body }] of postForm.mock.calls) {
            expect(body.has("scope")).toBe(scope !== undefined);
            expect(body.get("scope")).toBe(scope ?? null);
        }
        expect(getDpopProof).toHaveBeenLastCalledWith(store, "nonce");
        expect(postForm.mock.calls[1][1].extraHeaders).toEqual({ DPoP: "nonce_proof" });
    });
});
