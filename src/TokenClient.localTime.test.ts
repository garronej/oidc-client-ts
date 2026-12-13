import { MetadataService } from "./MetadataService";
import { OidcClientSettingsStore } from "./OidcClientSettings";
import { TokenClient, localTimeByResponse } from "./TokenClient";
import { JsonService } from "./JsonService";
import { RefreshState } from "./RefreshState";
import { UserManager } from "./UserManager";
import { WebStorageStateStore } from "./WebStorageStateStore";
import { InMemoryWebStorage } from "./InMemoryWebStorage";

describe.each(["exchangeCode", "exchangeRefreshToken"] as const)("%s local issue time", exchange => {
    afterEach(() => {
        jest.restoreAllMocks();
    });

    it.each([
        { name: "normal round trip", elapsedWallTime: 501, elapsedMonotonicTime: 501, uncertain: false },
        { name: "long round trip without a clock shift", elapsedWallTime: 120_501, elapsedMonotonicTime: 120_501, uncertain: false },
        { name: "small clock correction", elapsedWallTime: 526, elapsedMonotonicTime: 501, uncertain: false },
        { name: "forward correction at the tolerance", elapsedWallTime: 1_501, elapsedMonotonicTime: 501, uncertain: false },
        { name: "backward correction at the tolerance", elapsedWallTime: -499, elapsedMonotonicTime: 501, uncertain: false },
        { name: "forward correction beyond the tolerance", elapsedWallTime: 1_502, elapsedMonotonicTime: 501, uncertain: true },
        { name: "backward correction beyond the tolerance", elapsedWallTime: -500, elapsedMonotonicTime: 501, uncertain: true },
        { name: "large forward clock jump", elapsedWallTime: 120_501, elapsedMonotonicTime: 501, uncertain: true },
        { name: "large backward clock jump", elapsedWallTime: -119_499, elapsedMonotonicTime: 501, uncertain: true },
        { name: "sleep with a paused performance clock", elapsedWallTime: 120_501, elapsedMonotonicTime: 0, uncertain: true },
    ])("records the issue time for $name", async ({ elapsedWallTime, elapsedMonotonicTime, uncertain }) => {
        const settings = new OidcClientSettingsStore({
            authority: "https://authority.example",
            client_id: "client",
            redirect_uri: "https://app.example/callback",
            stateUrlParamValue: "state",
        });
        const metadataService = new MetadataService(settings);
        jest.spyOn(metadataService, "getTokenEndpoint").mockResolvedValue("https://authority.example/token");
        const subject = new TokenClient(settings, metadataService);
        const response = { access_token: "access_token" };
        const requestStartedAt = 1_700_000_000_000;
        let wallTime = requestStartedAt;
        let monotonicTime = 500;
        jest.spyOn(Date, "now").mockImplementation(() => wallTime);
        jest.spyOn(performance, "now").mockImplementation(() => monotonicTime);
        const postForm = jest.spyOn(subject["_jsonService"], "postForm").mockImplementation(async () => {
            wallTime += elapsedWallTime;
            monotonicTime += elapsedMonotonicTime;
            return response;
        });

        const result = exchange === "exchangeCode"
            ? await subject.exchangeCode({ code: "code", code_verifier: "verifier" })
            : await subject.exchangeRefreshToken({ refresh_token: "refresh_token" });

        expect(result).toBe(response);
        const issuedAt = localTimeByResponse.get(result);
        expect(issuedAt).toBe(uncertain ? null : Math.floor(wallTime - elapsedMonotonicTime / 2));
        // A timing anomaly must not consume the code or rotated refresh token a second time.
        expect(postForm).toHaveBeenCalledTimes(1);
    });
});

describe.each(["signin", "refresh"] as const)("%s issue-time propagation", exchange => {
    afterEach(() => {
        jest.restoreAllMocks();
    });

    it.each([false, true])("preserves the timestamp and tokens through user storage (clock shift: %s)", async clockShift => {
        const subject = new UserManager({
            authority: "https://authority.example",
            client_id: "client",
            redirect_uri: "https://app.example/callback",
            stateUrlParamValue: "state",
            response_mode: "query",
            scope: "api",
            userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
            metadata: {
                authorization_endpoint: "https://authority.example/authorize",
                token_endpoint: "https://authority.example/token",
            },
        });
        // Prepare the actual authorization state before simulating the token request's clocks.
        if (exchange === "signin") {
            await subject["_client"].createSigninRequest({ stateUrlParamValue: "state", transformUrl: url => url });
        }

        let wallTime = 1_700_000_000_000;
        let monotonicTime = 500;
        jest.spyOn(Date, "now").mockImplementation(() => wallTime);
        jest.spyOn(performance, "now").mockImplementation(() => monotonicTime);
        const tokenResponse = {
            access_token: "new_access_token",
            refresh_token: "new_refresh_token",
            token_type: "Bearer",
            scope: "api",
        };
        const postForm = jest.spyOn(JsonService.prototype, "postForm").mockImplementation(async () => {
            wallTime += clockShift ? 120_501 : 501;
            monotonicTime += 501;
            return tokenResponse;
        });

        const user = exchange === "signin"
            ? await subject.signinRedirectCallback("https://app.example/callback?state=state&code=code")
            : await subject["_useRefreshToken"]({
                state: new RefreshState({
                    refresh_token: "old_refresh_token",
                    session_state: null,
                    scope: "api",
                    profile: {
                        sub: "user",
                        iss: "https://authority.example",
                        aud: "client",
                        iat: 1_700_000_000,
                        exp: 1_700_003_600,
                    },
                }),
            });

        const expectedTime = clockShift ? null : 1_700_000_000_250;
        expect(user.__oidc_spa_localTimeWhenTokenIssued).toBe(expectedTime);
        expect(user.__oidc_spa_tokenResponse).toBe(tokenResponse);
        expect(user.access_token).toBe("new_access_token");
        expect(user.refresh_token).toBe("new_refresh_token");
        const restoredUser = await subject.getUser();
        expect(restoredUser?.__oidc_spa_localTimeWhenTokenIssued).toBe(expectedTime);
        expect(restoredUser?.access_token).toBe(user.access_token);
        expect(restoredUser?.refresh_token).toBe(user.refresh_token);
        expect(postForm).toHaveBeenCalledTimes(1);
    });
});
