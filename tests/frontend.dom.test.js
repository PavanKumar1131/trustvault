/**
 * Frontend DOM behaviour tests.
 *
 * The real public/index.html is loaded into a JSDOM document and the real
 * public/js/app.js is executed inside it. Only the network layer is replaced,
 * so every assertion is about the shipped controller, not about a copy of it.
 *
 * A fresh JSDOM window is created for every test, which keeps the state of
 * one test from leaking into the next.
 */

const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");

const indexHtml = fs.readFileSync(
    path.join(__dirname, "../public/index.html"),
    "utf8"
);
const appJs = fs.readFileSync(path.join(__dirname, "../public/js/app.js"), "utf8");

/** The markup without the two <script> tags — they are executed manually. */
const markup = indexHtml.replace(/<script[\s\S]*?<\/script>/g, "");

/**
 * Builds a stub for window.API.
 *
 * `handler(method, url, body)` returns `{status, body}`; anything it does not
 * answer is answered with an empty 200 so that a loader never fails just
 * because the test does not care about it.
 */
function createApiStub(handler) {
    const calls = [];

    function call(method, url, body) {
        calls.push({ method, url, body });

        const result = handler(method, url, body) || { status: 200, body: {} };
        const status = result.status === undefined ? 200 : result.status;

        const response = {
            ok: status >= 200 && status < 300,
            status,
            json: async () => result.body,
            text: async () => JSON.stringify(result.body),
            clone() {
                return response;
            }
        };

        return Promise.resolve(response);
    }

    /**
     * The download path of the controller reads the raw response: the status,
     * the blob and the `Content-Disposition` header. This stub answers all
     * three without touching the network.
     */
    function download(url) {
        calls.push({ method: "GET", url, download: true });

        const result = handler("GET", url) || { status: 200, body: {} };
        const status = result.status === undefined ? 200 : result.status;
        const headers = result.headers || {
            get: () => null
        };

        const response = {
            ok: status >= 200 && status < 300,
            status,
            headers,
            blob: async () => result.blob || null,
            json: async () => result.body,
            text: async () => JSON.stringify(result.body),
            clone() {
                return response;
            }
        };

        return Promise.resolve(response);
    }

    return {
        calls,
        get: (url) => call("GET", url),
        postJson: (url, body) => call("POST", url, body),
        putJson: (url, body) => call("PUT", url, body),
        patchJson: (url, body) => call("PATCH", url, body),
        postForm: (url, body) => call("POST", url, body),
        putForm: (url, body) => call("PUT", url, body),
        del: (url) => call("DELETE", url),
        download
    };
}

/** JSDOM windows created by the current test, closed again after it finishes. */
const liveDoms = [];

/**
 * Boots the application inside a fresh JSDOM window.
 *
 * @param {(method: string, url: string, body: any) => {status?: number, body?: any}} handler
 */
function boot(handler, url = "https://trustvault.test/") {
    const dom = new JSDOM("<!DOCTYPE html><html><body></body></html>", {
        url,
        runScripts: "outside-only",
        pretendToBeVisual: true
    });

    liveDoms.push(dom);

    const { window } = dom;

    window.document.open();
    window.document.write(markup);
    window.document.close();

    window.API = createApiStub(handler);

    window.eval(appJs);
    window.document.dispatchEvent(new window.Event("DOMContentLoaded"));

    return { dom, window, document: window.document };
}

afterEach(() => {
    while (liveDoms.length > 0) {
        const dom = liveDoms.pop();
        try {
            dom.window.close();
        } catch {
            // The window was already closed by the test itself.
        }
    }
});

/** Lets the pending promises inside the controller settle. */
function flush(window, times = 4) {
    let chain = Promise.resolve();
    for (let index = 0; index < times; index += 1) {
        chain = chain.then(() => new Promise((resolve) => window.setTimeout(resolve, 0)));
    }
    return chain;
}

const USER = {
    admin: { id: "11111111-1111-4111-8111-111111111111", name: "Rathna Iyer", email: "rathna@example.com", role: "admin" },
    document_owner: { id: "22222222-2222-4222-8222-222222222222", name: "Alice Nair", email: "alice@example.com", role: "document_owner" },
    viewer: { id: "33333333-3333-4333-8333-333333333333", name: "Arjun Rao", email: "arjun@example.com", role: "viewer" }
};

/** A default API handler that serves a signed-in user of the given role. */
function signedIn(role) {
    return (method, url) => {
        if (url.startsWith("/api/auth/me")) {
            return { status: 200, body: { user: USER[role] } };
        }
        if (url.startsWith("/api/documents/filters")) {
            return { status: 200, body: FILTERS };
        }
        return { status: 200, body: {} };
    };
}

/** The filter options the server would really offer. */
const FILTERS = {
    categories: ["Finance", "Legal"],
    owners: [{ name: "Alice Nair", email: "alice@example.com" }]
};

function visible(element) {
    if (!element) return false;
    if (element.hasAttribute("hidden")) return false;
    return !element.classList.contains("hidden");
}

describe("TrustVault Frontend: DOM behaviour", () => {
    // ── Role gating ───────────────────────────────────────────────────────────

    describe("1. Role gating of the navigation", () => {
        it("shows a Viewer Dashboard, Shared with me, Search and Request Document Owner Access", async () => {
            const { window, document } = boot(signedIn("viewer"));
            await flush(window);

            expect(visible(document.getElementById("nav-dashboard"))).toBe(true);
            expect(visible(document.getElementById("nav-shared"))).toBe(true);
            expect(visible(document.getElementById("nav-search"))).toBe(true);
            expect(visible(document.getElementById("nav-request-owner"))).toBe(true);

            expect(visible(document.getElementById("nav-documents"))).toBe(false);
            expect(visible(document.getElementById("nav-upload"))).toBe(false);
            expect(visible(document.getElementById("nav-admin-audit"))).toBe(false);
            expect(visible(document.getElementById("nav-admin-users"))).toBe(false);
            expect(visible(document.getElementById("nav-admin-requests"))).toBe(false);
            expect(visible(document.getElementById("nav-section-admin"))).toBe(false);
        });

        it("shows a Document Owner Dashboard, My documents, Shared with me, Upload and Search", async () => {
            const { window, document } = boot(signedIn("document_owner"));
            await flush(window);

            expect(visible(document.getElementById("nav-dashboard"))).toBe(true);
            expect(visible(document.getElementById("nav-documents"))).toBe(true);
            expect(visible(document.getElementById("nav-shared"))).toBe(true);
            expect(visible(document.getElementById("nav-upload"))).toBe(true);
            expect(visible(document.getElementById("nav-search"))).toBe(true);

            expect(visible(document.getElementById("nav-request-owner"))).toBe(false);
            expect(visible(document.getElementById("nav-admin-audit"))).toBe(false);
            expect(visible(document.getElementById("nav-admin-users"))).toBe(false);
            expect(visible(document.getElementById("nav-admin-requests"))).toBe(false);
        });

        it("shows an Admin Dashboard, Shared with me, Search, Audit log, Users and Requests — but no Upload", async () => {
            const { window, document } = boot(signedIn("admin"));
            await flush(window);

            expect(visible(document.getElementById("nav-dashboard"))).toBe(true);
            expect(visible(document.getElementById("nav-shared"))).toBe(true);
            expect(visible(document.getElementById("nav-search"))).toBe(true);
            expect(visible(document.getElementById("nav-admin-audit"))).toBe(true);
            expect(visible(document.getElementById("nav-admin-users"))).toBe(true);
            expect(visible(document.getElementById("nav-admin-requests"))).toBe(true);
            expect(visible(document.getElementById("nav-section-admin"))).toBe(true);

            expect(visible(document.getElementById("nav-upload"))).toBe(false);
            expect(visible(document.getElementById("nav-documents"))).toBe(false);
            expect(visible(document.getElementById("nav-request-owner"))).toBe(false);
        });

        it("shows only the visible nav items in the approved order", async () => {
            const expected = {
                admin: ["dashboard", "shared", "search", "admin-audit", "admin-users", "admin-requests"],
                document_owner: ["dashboard", "documents", "shared", "upload", "search"],
                viewer: ["dashboard", "shared", "search", "request-owner"]
            };

            for (const role of Object.keys(expected)) {
                const { window, document } = boot(signedIn(role));
                await flush(window);

                const visibleViews = Array.from(
                    document.querySelectorAll(".nav-item[data-view]")
                )
                    .filter((item) => visible(item))
                    .map((item) => item.getAttribute("data-view"));

                expect(visibleViews).toEqual(expected[role]);
            }
        });

        it("lands a Viewer on the real dashboard, not on Shared with me", async () => {
            const { window, document } = boot(signedIn("viewer"));
            await flush(window);

            expect(document.getElementById("view-dashboard").classList.contains("active")).toBe(true);
            expect(document.getElementById("view-shared").classList.contains("active")).toBe(false);
            expect(document.getElementById("viewer-stat-access").textContent).toBe("Viewer");
            expect(visible(document.getElementById("dash-viewer"))).toBe(true);
            expect(visible(document.getElementById("dash-owner"))).toBe(false);
            expect(visible(document.getElementById("dash-admin"))).toBe(false);
        });

        it("shows the signed-in identity and the role in the sidebar footer", async () => {
            const { window, document } = boot(signedIn("admin"));
            await flush(window);

            expect(document.getElementById("sidebar-user-email").textContent).toBe(
                "rathna@example.com"
            );
            expect(document.getElementById("sidebar-user-email").title).toBe(
                "rathna@example.com"
            );
            expect(document.getElementById("sidebar-role-text").textContent).toBe("Admin");
            expect(document.getElementById("sidebar-role").getAttribute("data-role")).toBe(
                "admin"
            );
            expect(document.getElementById("user-avatar-char").textContent).toBe("R");
        });

        it("shows the canonical role badge for all three roles", async () => {
            const expected = {
                admin: { initial: "R", label: "Admin" },
                document_owner: { initial: "A", label: "Document Owner" },
                viewer: { initial: "A", label: "Viewer" }
            };

            for (const role of ["admin", "document_owner", "viewer"]) {
                const { window, document } = boot(signedIn(role));
                await flush(window);

                expect(document.getElementById("user-avatar-char").textContent).toBe(
                    expected[role].initial
                );
                expect(document.getElementById("sidebar-role-text").textContent).toBe(
                    expected[role].label
                );
                expect(document.getElementById("sidebar-role").getAttribute("data-role")).toBe(
                    role
                );
            }
        });

        it("keeps a long email available in full through the tooltip", async () => {
            const longEmail =
                "alexandra.very-long-department-name@international-example-company.test";
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return {
                        status: 200,
                        body: {
                            user: { ...USER.viewer, email: longEmail }
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            const email = document.getElementById("sidebar-user-email");
            expect(email.textContent).toBe(longEmail);
            expect(email.title).toBe(longEmail);
        });

        it("opens the existing profile view and signs out through the server", async () => {
            const { window, document } = boot(signedIn("admin"));
            await flush(window);

            document.getElementById("btn-account").click();
            expect(document.getElementById("view-profile").classList.contains("active")).toBe(
                true
            );
            expect(document.getElementById("view-dashboard").classList.contains("active")).toBe(
                false
            );

            document.getElementById("logout-btn").click();
            await flush(window);

            expect(
                window.API.calls.some(
                    (call) => call.method === "POST" && call.url === "/api/auth/logout"
                )
            ).toBe(true);
            expect(visible(document.getElementById("auth-screen"))).toBe(true);
            expect(visible(document.getElementById("app-shell"))).toBe(false);
        });
    });

    // ── Escaping ──────────────────────────────────────────────────────────────

    describe("1a. Admin Requests page", () => {
        const requestRow = {
            id: "44444444-4444-4444-8444-444444444444",
            requesterId: USER.viewer.id,
            requestType: "document_owner_upgrade",
            requestedRole: "document_owner",
            status: "pending",
            reason: "I need to publish the quarterly finance pack.",
            decisionNote: null,
            submittedAt: "2026-10-01T00:00:00.000Z",
            decidedAt: null,
            nextEligibleAt: null,
            requester: {
                id: USER.viewer.id,
                name: "Arjun Rao",
                email: USER.viewer.email,
                role: "viewer"
            }
        };

        function adminReviewHandler(decisionResponse) {
            const listCalls = [];

            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/requests?")) {
                    const params = new URL("https://trustvault.test" + url).searchParams;

                    if (params.get("limit") === "1") {
                        const status = params.get("status");
                        return {
                            status: 200,
                            body: { requests: [], total: status === "pending" ? 1 : 0 }
                        };
                    }

                    listCalls.push(url);
                    return {
                        status: 200,
                        body: { requests: [{ ...requestRow }], total: 1 }
                    };
                }
                if (method === "POST" && /\/api\/admin\/requests\/[^/]+\/(approve|reject)$/.test(url)) {
                    return decisionResponse;
                }
                if (url.startsWith("/api/admin/users?")) {
                    return { status: 200, body: { users: [], total: 0 } };
                }
                return { status: 200, body: {} };
            };

            handler.listCalls = listCalls;
            return handler;
        }

        async function openAdminRequests(window, document) {
            await flush(window);
            document.getElementById("nav-admin-requests").click();
            await flush(window);
        }

        async function openDecision(window, document, action) {
            await openAdminRequests(window, document);
            const row = document.querySelector("#admin-requests-tbody tr");
            const button = Array.from(row.querySelectorAll("button")).find(
                (entry) => entry.textContent === action
            );
            if (!button) {
                throw new Error(JSON.stringify({
                    tbody: document.getElementById("admin-requests-tbody").textContent,
                    error: document.getElementById("admin-requests-error").textContent,
                    calls: window.API.calls.map((call) => call.url)
                }));
            }
            button.click();
            await flush(window);
        }

        function submitDecision(window, document, action, note) {
            const inputId = action === "Approve" ? "admin-approve-reason" : "admin-reject-note";
            const formId = action === "Approve" ? "admin-approve-form" : "admin-reject-form";
            document.getElementById(inputId).value = note;
            document.getElementById(formId).dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
        }

        it("renders the real six-column request list with real counts", async () => {
            const handler = adminReviewHandler({ status: 200, body: {} });
            const { window, document } = boot(handler);
            await openAdminRequests(window, document);

            const headers = Array.from(
                document.querySelectorAll("#admin-requests-table thead th")
            ).map((th) => th.textContent.trim());
            expect(headers).toEqual([
                "Requester",
                "Requested role",
                "Submitted",
                "Status",
                "Request details",
                "Actions"
            ]);

            const row = document.querySelector("#admin-requests-tbody tr");
            expect(row.textContent).toContain("Arjun Rao");
            expect(row.textContent).toContain(USER.viewer.email);
            expect(row.textContent).toContain("Document Owner");
            expect(row.textContent).toContain("Pending");
            expect(row.textContent).toContain("quarterly finance pack");
            expect(row.querySelectorAll("td").length).toBe(6);
            expect(document.getElementById("requests-count-pending").textContent).toBe("1");
            expect(document.getElementById("requests-count-approved").textContent).toBe("0");
            expect(document.getElementById("requests-count-rejected").textContent).toBe("0");
        });

        it("uses the backend-confirmed role before announcing an approval and refreshes the list", async () => {
            const handler = adminReviewHandler({
                status: 200,
                body: {
                    request: { ...requestRow, status: "approved" },
                    user: { ...USER.viewer, role: "document_owner" }
                }
            });
            const { window, document } = boot(handler);
            await openDecision(window, document, "Approve");

            expect(
                document.getElementById("admin-approve-modal").classList.contains("hidden")
            ).toBe(false);
            expect(document.getElementById("admin-approve-desc").textContent).toContain(
                "Arjun Rao"
            );

            submitDecision(
                window,
                document,
                "Approve",
                "Approved after reviewing the submitted business need."
            );
            await flush(window);

            const toastText = document.getElementById("toast-container").textContent;
            expect(toastText).toContain("Request approved.");
            expect(
                document.getElementById("admin-approve-modal").classList.contains("hidden")
            ).toBe(true);

            const approvalCall = window.API.calls.find(
                (call) =>
                    call.url.startsWith("/api/admin/requests/") &&
                    call.method === "POST"
            );
            expect(approvalCall).toBeTruthy();
            expect(approvalCall.body).toEqual({
                decisionNote: "Approved after reviewing the submitted business need."
            });

            // The list and the counters are read again after the decision.
            expect(handler.listCalls.length).toBeGreaterThanOrEqual(2);
        });

        it("requires an approval reason before sending the decision", async () => {
            const handler = adminReviewHandler({
                status: 200,
                body: {
                    request: { ...requestRow, status: "approved" },
                    user: { ...USER.viewer, role: "document_owner" }
                }
            });
            const { window, document } = boot(handler);
            await openDecision(window, document, "Approve");

            submitDecision(window, document, "Approve", "");
            await flush(window);

            expect(
                window.API.calls.some(
                    (call) =>
                        call.method === "POST" &&
                        call.url.startsWith("/api/admin/requests/")
                )
            ).toBe(false);
            expect(document.getElementById("admin-approve-reason-error").textContent).toContain(
                "Approval reason is required"
            );
            expect(
                document.getElementById("admin-approve-modal").classList.contains("hidden")
            ).toBe(false);
        });

        it("rejects with an optional note through the modal", async () => {
            const handler = adminReviewHandler({
                status: 200,
                body: {
                    request: { ...requestRow, status: "rejected" },
                    user: { ...USER.viewer, role: "viewer" }
                }
            });
            const { window, document } = boot(handler);
            await openDecision(window, document, "Reject");

            expect(document.getElementById("admin-reject-desc").textContent).toContain(
                "keeps their current role"
            );

            submitDecision(window, document, "Reject", "");
            await flush(window);

            const rejectCall = window.API.calls.find(
                (call) =>
                    call.method === "POST" &&
                    call.url.endsWith("/reject")
            );
            expect(rejectCall).toBeTruthy();
            expect(rejectCall.body).toEqual({ decisionNote: "" });
            expect(document.getElementById("toast-container").textContent).toContain(
                "Request rejected."
            );
            expect(
                document.getElementById("admin-reject-modal").classList.contains("hidden")
            ).toBe(true);
        });

        it("does not display a decision outcome when the backend operation fails", async () => {
            const handler = adminReviewHandler({
                status: 500,
                body: { message: "Decision failed" }
            });
            const { window, document } = boot(handler);
            await openDecision(window, document, "Approve");

            submitDecision(
                window,
                document,
                "Approve",
                "Approved after reviewing the submitted business need."
            );
            await flush(window);

            const toastText = document.getElementById("toast-container").textContent;
            expect(toastText).not.toContain("Request approved");
            expect(document.getElementById("admin-approve-error").textContent).toContain(
                "Decision failed"
            );
            expect(
                document.getElementById("admin-approve-modal").classList.contains("hidden")
            ).toBe(false);
        });

        it("shows every stored request detail in a read-only modal", async () => {
            const resolved = {
                ...requestRow,
                status: "rejected",
                decisionNote: "The business need was not demonstrated.",
                decidedAt: "2026-10-03T00:00:00.000Z",
                nextEligibleAt: "2026-10-10T00:00:00.000Z",
                decidedBy: { id: USER.admin.id, name: USER.admin.name, email: USER.admin.email }
            };
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/requests?")) {
                    const params = new URL("https://trustvault.test" + url).searchParams;
                    return params.get("limit") === "1"
                        ? { status: 200, body: { requests: [], total: 0 } }
                        : { status: 200, body: { requests: [resolved], total: 1 } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await openAdminRequests(window, document);

            const view = Array.from(
                document.querySelectorAll("#admin-requests-tbody button")
            ).find((button) => button.textContent === "View details");
            view.click();
            await flush(window);

            expect(
                document.getElementById("admin-request-details-modal").classList.contains("hidden")
            ).toBe(false);
            expect(document.getElementById("request-detail-requester").textContent).toBe(
                "Arjun Rao"
            );
            expect(document.getElementById("request-detail-email").textContent).toBe(
                USER.viewer.email
            );
            expect(document.getElementById("request-detail-current-role").textContent).toBe(
                "Viewer"
            );
            expect(document.getElementById("request-detail-requested-role").textContent).toBe(
                "Document Owner"
            );
            expect(document.getElementById("request-detail-reason").textContent).toContain(
                "quarterly finance pack"
            );
            expect(document.getElementById("request-detail-decision").textContent).toBe(
                "The business need was not demonstrated."
            );
            expect(document.getElementById("request-detail-decided-by").textContent).toBe(
                USER.admin.name
            );
            expect(document.getElementById("request-detail-next-eligible").textContent).not.toBe(
                "—"
            );
        });

        it("does not request Admin request data for a Viewer and blocks navigation", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) return { status: 200, body: { user: USER.viewer } };
                if (url.startsWith("/api/admin/requests")) throw new Error("Viewer reached Admin API");
                return { status: 200, body: {} };
            };
            const { window, document } = boot(handler);
            await flush(window);
            document.getElementById("nav-admin-requests").click();
            await flush(window);
            expect(window.API.calls.some((call) => call.url.startsWith("/api/admin/requests"))).toBe(false);
            expect(document.getElementById("view-admin-requests").classList.contains("active")).toBe(false);
        });
    });

    describe("1b. Dedicated role-request pages and profile cleanup", () => {
        const pendingRequest = {
            id: "77777777-7777-4777-8777-777777777777",
            requestType: "document_owner_upgrade",
            requestedRole: "document_owner",
            status: "pending",
            submittedAt: "2026-10-01T00:00:00.000Z",
            decidedAt: null,
            reviewerRole: "admin",
            decisionNote: null,
            reason: '<img src=x onerror="window.__pwned=1">'
        };

        async function openRequestPage(window, document, view) {
            await flush(window);
            document.getElementById("nav-request-owner").click();
            await flush(window);
        }

        it("loads the Viewer request history, escapes text, and cancels only pending rows", async () => {
            const rejectedRequest = {
                ...pendingRequest,
                id: "88888888-8888-4888-8888-888888888888",
                status: "rejected",
                decidedAt: "2026-09-20T00:00:00.000Z",
                decisionNote: '<img src=x onerror="window.__pwned=1">'
            };
            let list = [pendingRequest, rejectedRequest];
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) return { status: 200, body: { user: USER.viewer } };
                if (url === "/api/requests/mine") return { status: 200, body: { requests: list } };
                if (method === "POST" && url.endsWith("/cancel")) {
                    list = [
                        rejectedRequest,
                        {
                            ...pendingRequest,
                            status: "cancelled",
                            decidedAt: "2026-10-02T00:00:00.000Z"
                        }
                    ];
                    return { status: 200, body: { request: list[1] } };
                }
                return { status: 200, body: {} };
            };
            const { window, document } = boot(handler);
            await openRequestPage(window, document, "owner");

            const history = document.getElementById("request-owner-history-tbody");
            expect(document.getElementById("view-request-owner").classList.contains("active")).toBe(true);
            expect(history.textContent).toContain("Document Owner upgrade");
            expect(history.textContent).toContain("Document Owner");
            expect(history.textContent).toContain("Pending");
            expect(history.textContent).toContain("Rejected");
            expect(history.textContent).toContain("img src=x");
            expect(history.querySelectorAll("img")).toHaveLength(0);
            expect(window.__pwned).toBeUndefined();

            // A pending request blocks a second submission.
            expect(document.getElementById("request-owner-submit").disabled).toBe(true);
            expect(document.getElementById("request-owner-disabled-reason").textContent).toContain(
                "already have a pending"
            );

            const cancel = history.querySelector("button");
            expect(cancel.textContent).toBe("Cancel");
            cancel.click();
            await flush(window);

            expect(
                window.API.calls.some(
                    (call) =>
                        call.method === "POST" &&
                        call.url === "/api/requests/" + pendingRequest.id + "/cancel"
                )
            ).toBe(true);
            expect(history.textContent).toContain("Cancelled");
            expect(history.querySelectorAll("button")).toHaveLength(0);
            expect(document.getElementById("request-owner-submit").disabled).toBe(false);
        });

        it("submits a Viewer's Document Owner request through the authenticated endpoint without changing the role", async () => {
            let submitted = null;
            const handler = (method, url, body) => {
                if (url.startsWith("/api/auth/me")) return { status: 200, body: { user: USER.viewer } };
                if (url === "/api/requests/mine") {
                    return { status: 200, body: { requests: submitted ? [submitted] : [] } };
                }
                if (method === "POST" && url === "/api/requests") {
                    submitted = { ...pendingRequest, reason: body.reason, status: "pending" };
                    return { status: 201, body: { request: submitted } };
                }
                return { status: 200, body: {} };
            };
            const { window, document } = boot(handler);
            await openRequestPage(window, document, "owner");

            expect(document.getElementById("request-owner-submit").disabled).toBe(false);
            const reason = document.getElementById("request-owner-reason");
            reason.value = "Need to manage my documents";
            reason.dispatchEvent(new window.Event("input", { bubbles: true }));
            expect(document.getElementById("request-owner-counter").textContent).toBe("27 / 500");

            document.getElementById("request-owner-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window);

            const call = window.API.calls.find(
                (entry) => entry.method === "POST" && entry.url === "/api/requests"
            );
            expect(call.body).toEqual({
                requestType: "document_owner_upgrade",
                reason: "Need to manage my documents"
            });
            expect(document.getElementById("request-owner-feedback").textContent).toContain(
                "submitted and is pending review"
            );
            expect(document.getElementById("request-owner-history-tbody").textContent).toContain(
                "Pending"
            );
            expect(document.getElementById("request-owner-submit").disabled).toBe(true);

            // The role is only changed by an admin decision confirmed by the server.
            expect(document.getElementById("sidebar-role-text").textContent).toBe("Viewer");
        });

        it("does not render a Document Owner downgrade page or navigation entry", () => {
            expect(indexHtml).not.toContain("nav-request-viewer");
            expect(indexHtml).not.toContain("view-request-viewer");
            expect(appJs).not.toContain("request-viewer");
        });

        it("reports a request-history failure and retries it", async () => {
            let fail = true;
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) return { status: 200, body: { user: USER.viewer } };
                if (url === "/api/requests/mine") {
                    return fail
                        ? { status: 500, body: { message: "Request history is unavailable" } }
                        : { status: 200, body: { requests: [] } };
                }
                return { status: 200, body: {} };
            };
            const { window, document } = boot(handler);
            await openRequestPage(window, document, "owner");

            expect(visible(document.getElementById("request-owner-history-error"))).toBe(true);
            expect(document.getElementById("request-owner-history-error").textContent).toContain(
                "Request history is unavailable"
            );
            expect(visible(document.getElementById("request-owner-history-retry"))).toBe(true);
            expect(document.getElementById("request-owner-submit").disabled).toBe(true);

            fail = false;
            document.getElementById("request-owner-history-retry").click();
            await flush(window);

            expect(visible(document.getElementById("request-owner-history-error"))).toBe(false);
            expect(document.getElementById("request-owner-history-tbody").textContent).toContain(
                "You have not submitted any requests yet."
            );
            expect(document.getElementById("request-owner-submit").disabled).toBe(false);
        });

        it("keeps every profile limited to account information and the two account forms", async () => {
            const roleLabels = {
                admin: "Admin",
                document_owner: "Document Owner",
                viewer: "Viewer"
            };

            for (const role of Object.keys(roleLabels)) {
                const { window, document } = boot(signedIn(role));
                await flush(window);
                document.getElementById("btn-account").click();
                await flush(window);

                const profile = document.getElementById("view-profile");
                expect(profile.classList.contains("active")).toBe(true);
                expect(document.getElementById("profile-name").value).toBe(USER[role].name);
                expect(document.getElementById("profile-email").value).toBe(USER[role].email);
                expect(document.getElementById("profile-role").value).toBe(roleLabels[role]);
                expect(document.getElementById("profile-form")).toBeTruthy();
                expect(document.getElementById("password-form")).toBeTruthy();

                // Role requests and their history live on their own pages only.
                expect(profile.querySelector("#role-request-form")).toBeNull();
                expect(profile.querySelector("#my-requests-tbody")).toBeNull();
                expect(profile.querySelector("#request-owner-form")).toBeNull();
                expect(profile.querySelector("#request-viewer-form")).toBeNull();
            }
        });

        it("updates the profile and changes the password through the existing account endpoints", async () => {
            const handler = (method, url, body) => {
                if (method === "GET" && url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (method === "PUT" && url === "/api/auth/me") {
                    return {
                        status: 200,
                        body: { user: { ...USER.viewer, name: body.name, email: body.email } }
                    };
                }
                if (method === "POST" && url === "/api/auth/change-password") {
                    return { status: 200, body: { message: "Password changed" } };
                }
                return { status: 200, body: {} };
            };
            const { window, document } = boot(handler);
            await flush(window);
            document.getElementById("btn-account").click();
            await flush(window);

            document.getElementById("profile-name").value = "Arjun Rao";
            document.getElementById("profile-email").value = "arjun.rao@example.com";
            document.getElementById("profile-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window);

            const update = window.API.calls.find(
                (call) => call.method === "PUT" && call.url === "/api/auth/me"
            );
            expect(update.body).toEqual({
                name: "Arjun Rao",
                email: "arjun.rao@example.com"
            });
            expect(document.getElementById("profile-success").textContent).toBe(
                "Your profile was updated."
            );
            expect(document.getElementById("sidebar-user-email").textContent).toBe(
                "arjun.rao@example.com"
            );

            document.getElementById("pw-current").value = "OldPassword!2026";
            document.getElementById("pw-new").value = "NewPassword!2026";
            document.getElementById("password-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window);

            const change = window.API.calls.find(
                (call) => call.method === "POST" && call.url === "/api/auth/change-password"
            );
            expect(change.body).toEqual({
                currentPassword: "OldPassword!2026",
                newPassword: "NewPassword!2026"
            });
            expect(document.getElementById("password-success").textContent).toBe(
                "Your password was changed."
            );
            expect(document.getElementById("pw-current").value).toBe("");
        });
    });

    // ── Landing entry point ───────────────────────────────────────────────────

    describe("1c. Landing entry point", () => {
        it("opens the registration form when /app is entered with mode=register", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return {
                        status: 401,
                        body: { message: "Authentication required" }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(
                handler,
                "https://trustvault.test/app?mode=register"
            );
            await flush(window);

            expect(
                document.getElementById("register-form").classList.contains("hidden")
            ).toBe(false);
            expect(
                document.getElementById("login-form").classList.contains("hidden")
            ).toBe(true);
            expect(
                document
                    .getElementById("auth-tab-register")
                    .getAttribute("aria-selected")
            ).toBe("true");
        });
    });

    describe("2. User content is never executed as markup", () => {
        const hostileName = '<img src=x onerror="window.__pwned=1">';

        it("renders a hostile document name as plain text", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.document_owner } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: { categories: [], owners: [] } };
                }
                if (url.startsWith("/api/documents?")) {
                    return {
                        status: 200,
                        body: {
                            documents: [
                                {
                                    id: "44444444-4444-4444-8444-444444444444",
                                    name: hostileName,
                                    category: "General",
                                    file_size: 1024,
                                    created_at: "2026-01-01T00:00:00.000Z",
                                    access_level: "owner"
                                }
                            ],
                            page: 1,
                            limit: 20,
                            count: 1
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-documents").click();
            await flush(window);

            const tbody = document.getElementById("documents-tbody");
            expect(tbody.textContent).toContain(hostileName);
            expect(tbody.querySelectorAll("img").length).toBe(0);
            expect(window.__pwned).toBeUndefined();
        });

        it("renders a hostile audit user name as plain text", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/audit-logs")) {
                    return {
                        status: 200,
                        body: {
                            logs: [
                                {
                                    id: 1,
                                    created_at: "2026-01-01T00:00:00.000Z",
                                    action: "auth_login",
                                    outcome: "success",
                                    actor_email: '<script>window.__x=1</script>'
                                }
                            ],
                            nextCursor: null,
                            worthALook: null
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-audit").click();
            await flush(window);

            const tbody = document.getElementById("audit-tbody");
            expect(tbody.textContent).toContain("<script>window.__x=1</script>");
            expect(tbody.querySelectorAll("script").length).toBe(0);
            expect(window.__x).toBeUndefined();
        });
    });

    // ── Duplicate submit guard ────────────────────────────────────────────────

    describe("3. A button cannot submit twice", () => {
        it("sends only one sign-in request when the form is submitted twice", async () => {
            const handler = (method, url) => {
                if (url === "/api/auth/login") {
                    return { status: 200, body: { message: "Login successful" } };
                }
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);

            document.getElementById("login-email").value = "arjun@example.com";
            document.getElementById("login-password").value = "StrongTestPassword!2026";

            const form = document.getElementById("login-form");
            form.dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
            form.dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));

            await flush(window);

            const logins = window.API.calls.filter((entry) => entry.url === "/api/auth/login");
            expect(logins.length).toBe(1);
        });

        it("disables the submit button while the request is running", async () => {
            const handler = (method, url) => {
                if (url === "/api/auth/login") {
                    return { status: 200, body: { message: "Login successful" } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);

            document.getElementById("login-email").value = "arjun@example.com";
            document.getElementById("login-password").value = "StrongTestPassword!2026";

            const button = document.getElementById("login-btn");
            const form = document.getElementById("login-form");
            form.dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));

            expect(button.disabled).toBe(true);

            await flush(window);

            expect(button.disabled).toBe(false);
        });
    });

    // ── Sign-in failures ──────────────────────────────────────────────────────

    describe("4. Sign-in failures are reported truthfully", () => {
        it("shows the server's own message for a wrong password", async () => {
            const handler = (method, url) => {
                if (url === "/api/auth/login") {
                    return { status: 401, body: { message: "Invalid email or password" } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);

            document.getElementById("login-email").value = "arjun@example.com";
            document.getElementById("login-password").value = "wrong-password";

            document
                .getElementById("login-form")
                .dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
            await flush(window);

            const error = document.getElementById("login-error");
            expect(error.classList.contains("hidden")).toBe(false);
            expect(error.textContent).toBe("Invalid email or password");
            expect(error.textContent).not.toMatch(/session/i);
        });

        it("shows the disabled message when the account is disabled", async () => {
            const handler = (method, url) => {
                if (url === "/api/auth/login") {
                    return {
                        status: 403,
                        body: {
                            message: "This account is disabled. Contact an administrator.",
                            code: "ACCOUNT_DISABLED"
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);

            document.getElementById("login-email").value = "arjun@example.com";
            document.getElementById("login-password").value = "StrongTestPassword!2026";

            document
                .getElementById("login-form")
                .dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
            await flush(window);

            expect(document.getElementById("login-error").textContent).toBe(
                "This account is disabled. Contact an administrator."
            );
        });

        it("returns to the sign-in screen when a session has expired", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 401, body: { message: "Authentication required" } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-shared").click();
            await flush(window);

            expect(visible(document.getElementById("auth-screen"))).toBe(true);
            expect(visible(document.getElementById("app-shell"))).toBe(false);
            expect(document.getElementById("login-error").textContent).toMatch(/session/i);
        });
    });

    // ── The confirmation wording ──────────────────────────────────────────────

    describe("5. The confirmation dialogs state what will happen", () => {
        it("warns that deleting is permanent and that audit records are kept", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.document_owner } };
                }
                if (url.startsWith("/api/documents?")) {
                    return {
                        status: 200,
                        body: {
                            documents: [
                                {
                                    id: "55555555-5555-4555-8555-555555555555",
                                    name: "report.pdf",
                                    category: "General",
                                    file_size: 1024,
                                    created_at: "2026-01-01T00:00:00.000Z",
                                    access_level: "owner"
                                }
                            ],
                            page: 1,
                            limit: 20,
                            count: 1
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-documents").click();
            await flush(window);

            const deleteButton = Array.from(
                document.getElementById("documents-tbody").querySelectorAll("button")
            ).find((button) => button.textContent === "Delete");
            expect(deleteButton).toBeTruthy();

            deleteButton.click();
            await flush(window);

            const message = document.getElementById("confirm-message").textContent;
            expect(message).toContain(
                "report.pdf will be permanently deleted and access for everyone it was shared with ends."
            );
            expect(message).toContain("This cannot be undone.");
            expect(message).toContain("Audit records about this document are kept.");
            expect(visible(document.getElementById("confirm-modal"))).toBe(true);
        });

        it("states what disabling an account does", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/users")) {
                    return {
                        status: 200,
                        body: {
                            users: [
                                {
                                    id: USER.viewer.id,
                                    name: "John Doe",
                                    email: "john@example.com",
                                    role: "viewer",
                                    is_disabled: false
                                }
                            ],
                            total: 1,
                            limit: 50,
                            offset: 0
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            const disableButton = Array.from(
                document.getElementById("admin-users-tbody").querySelectorAll("button")
            ).find((button) => button.textContent === "Disable");
            expect(disableButton).toBeTruthy();

            disableButton.click();
            await flush(window);

            const message = document.getElementById("confirm-message").textContent;
            expect(message).toContain(
                "John Doe (john@example.com) is signed out now and cannot sign in until an Admin enables the account."
            );
            expect(message).toContain("The action is recorded in the audit log.");
        });
    });

    // ── The truthful integrity status ─────────────────────────────────────────

    describe("6. The integrity status tells the truth", () => {
        async function verifyWithResponse(verificationResult) {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/verify-chain")) {
                    return verificationResult;
                }
                return { status: 200, body: {} };
            };

            const context = boot(handler);
            await flush(context.window);

            context.document.getElementById("nav-admin-audit").click();
            await flush(context.window);

            context.document.getElementById("btn-verify-chain").click();
            await flush(context.window);

            return context;
        }

        async function verifyWith(body) {
            return verifyWithResponse({ status: 200, body });
        }

        it("says VERIFIED when the server reports a valid chain", async () => {
            const { document } = await verifyWith({
                valid: true,
                totalEntries: 452,
                reason: null,
                brokenAtId: null
            });

            expect(document.getElementById("audit-integrity-title").textContent).toBe(
                "INTEGRITY: VERIFIED"
            );
            expect(document.getElementById("audit-integrity-text").textContent).toContain("452");
            expect(
                document.getElementById("audit-chain-status-ext").childElementCount
            ).toBe(0);
            expect(
                document.getElementById("audit-integrity-card").classList.contains("is-valid")
            ).toBe(true);
        });

        it("keeps the documented incident and its server-provided segment visible", async () => {
            const { document } = await verifyWith({
                valid: false,
                status: "documented_incident",
                reason: "documented_historical_incident",
                brokenAtId: 512,
                totalEntries: 620,
                latestEntryId: 620,
                segment2: {
                    startId: 513,
                    endId: 620,
                    valid: true,
                    entriesCount: 108
                },
                appendHealth: {
                    active: true,
                    extendsLatest: true,
                    latestId: 620
                },
                incident: { code: "INC-2026-777", brokenAtId: 512 }
            });

            const title = document.getElementById("audit-integrity-title");
            const text = document.getElementById("audit-integrity-text");
            const details = document.getElementById("audit-chain-status-ext");
            const card = document.getElementById("audit-integrity-card");

            expect(title.textContent).toBe("INTEGRITY: FAILED");
            expect(text.textContent).toContain("INC-2026-777");
            expect(text.textContent).toContain("512");
            expect(text.textContent).toMatch(/preserved/i);
            expect(text.textContent).toMatch(/segmented/i);
            expect(text.textContent).not.toContain("INC-2026-438");

            expect(details.textContent).toContain("Post-incident segment 513 → 620");
            expect(details.textContent).toContain("108 entries");
            expect(details.textContent).toContain("Verified intact");
            expect(details.textContent).toContain("Append health (latest 620)");
            expect(details.textContent).toContain("Active & continuous");
            expect(details.textContent).not.toContain("INC-2026-438");

            expect(card.classList.contains("is-invalid")).toBe(true);
            expect(card.classList.contains("is-incident")).toBe(true);
            expect(card.classList.contains("is-valid")).toBe(false);
        });

        it("shows no segment or append row unless the server supplies it", async () => {
            const { document } = await verifyWith({
                valid: false,
                status: "documented_incident",
                brokenAtId: 438,
                totalEntries: 452,
                incident: { code: "INC-2026-438" }
            });

            expect(document.getElementById("audit-integrity-title").textContent).toBe(
                "INTEGRITY: FAILED"
            );
            expect(
                document.getElementById("audit-chain-status-ext").childElementCount
            ).toBe(0);
        });

        it("says FAILED and names the broken entry when the chain is broken", async () => {
            const { document } = await verifyWith({
                valid: false,
                status: "failed",
                totalEntries: 452,
                reason: "broken_link",
                brokenAtId: 438
            });

            expect(document.getElementById("audit-integrity-title").textContent).toBe(
                "INTEGRITY: FAILED"
            );
            expect(document.getElementById("audit-integrity-text").textContent).toContain("438");
            expect(document.getElementById("audit-integrity-text").textContent).toMatch(
                /server-side investigation/
            );
            expect(
                document.getElementById("audit-chain-status-ext").childElementCount
            ).toBe(0);
            expect(
                document.getElementById("audit-integrity-card").classList.contains("is-incident")
            ).toBe(false);
        });

        it("says NOT VERIFIED when the server reports nothing", async () => {
            const { document } = await verifyWith({});

            expect(document.getElementById("audit-integrity-title").textContent).toBe(
                "INTEGRITY: NOT VERIFIED"
            );
            expect(document.getElementById("audit-integrity-text").textContent).toMatch(
                /did not report a verification result/
            );
            expect(
                document.getElementById("audit-chain-status-ext").childElementCount
            ).toBe(0);
        });

        it("never turns an unavailable verifier into success", async () => {
            const { document } = await verifyWith({
                valid: false,
                status: "unavailable",
                message: "Unable to verify audit chain: database or verifier unavailable"
            });

            expect(document.getElementById("audit-integrity-title").textContent).toBe(
                "INTEGRITY: NOT VERIFIED"
            );
            expect(document.getElementById("audit-integrity-text").textContent).toBe(
                "Unable to verify audit chain: database or verifier unavailable"
            );
            expect(
                document.getElementById("audit-integrity-card").classList.contains("is-valid")
            ).toBe(false);
        });

        it("treats a 503 verification response as unavailable", async () => {
            const { document } = await verifyWithResponse({
                status: 503,
                body: {
                    valid: false,
                    status: "unavailable",
                    message: "Unable to verify audit chain: database or verifier unavailable"
                }
            });

            expect(document.getElementById("audit-integrity-title").textContent).toBe(
                "INTEGRITY: NOT VERIFIED"
            );
            expect(document.getElementById("audit-integrity-text").textContent).toMatch(
                /Unable to verify audit chain/
            );
        });

        it("verifies with a read-only GET and never mutates audit records", async () => {
            const { window } = await verifyWith({
                valid: true,
                totalEntries: 452,
                reason: "ok"
            });

            const verificationCalls = window.API.calls.filter((call) =>
                call.url.startsWith("/api/admin/verify-chain")
            );

            expect(verificationCalls.length).toBeGreaterThan(0);
            expect(verificationCalls.every((call) => call.method === "GET")).toBe(true);
            expect(
                window.API.calls.some(
                    (call) =>
                        call.method !== "GET" &&
                        /\/api\/admin\/(verify-chain|audit-logs)/.test(call.url)
                )
            ).toBe(false);
        });
    });

    // ── The worth-a-look banner ───────────────────────────────────────────────

    describe("7. The worth-a-look banner only appears with real data", () => {
        it("stays hidden while the server reports no refusals", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/audit-logs")) {
                    return { status: 200, body: { logs: [], nextCursor: null, worthALook: null } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-audit").click();
            await flush(window);

            expect(visible(document.getElementById("audit-worth-look"))).toBe(false);
        });

        it("names the account and the number of refusals the server reported", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/audit-logs")) {
                    return {
                        status: 200,
                        body: {
                            logs: [],
                            nextCursor: null,
                            worthALook: {
                                email: "arjun@example.com",
                                name: "Arjun Rao",
                                count: 2,
                                windowMinutes: 1
                            }
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-audit").click();
            await flush(window);

            expect(visible(document.getElementById("audit-worth-look"))).toBe(true);
            expect(document.getElementById("audit-worth-look-text").textContent).toBe(
                "arjun@example.com was refused 2 times in 1 minute"
            );
        });
    });

    // ── The filters really reach the API ──────────────────────────────────────

    describe("8. The list filters are sent to the server", () => {
        it("sends the search term, the category and the date range of My documents", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.document_owner } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: FILTERS };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 200, body: { documents: [], page: 1, limit: 20, count: 0 } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("doc-search").value = "report";
            document.getElementById("doc-category-filter").value = "Finance";
            document.getElementById("doc-from-filter").value = "2026-01-01";
            document.getElementById("doc-to-filter").value = "2026-02-01";

            document.getElementById("nav-documents").click();
            await flush(window);

            const call = window.API.calls
                .filter((entry) => entry.url.startsWith("/api/documents?"))
                .pop();

            expect(call).toBeTruthy();
            expect(call.url).toContain("owned=true");
            expect(call.url).toContain("q=report");
            expect(call.url).toContain("category=Finance");
            expect(call.url).toContain("from=2026-01-01");
            expect(call.url).toContain("to=2026-02-01");
        });

        it("searches by category alone without a text term", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: FILTERS };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 200, body: { documents: [], page: 1, limit: 20, count: 0 } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            window.API.calls.length = 0;
            document.getElementById("search-category-filter").value = "Finance";
            document.getElementById("btn-search").click();
            await flush(window);

            const call = window.API.calls.find((entry) =>
                entry.url.startsWith("/api/documents?")
            );

            expect(call).toBeTruthy();
            expect(call.url).toContain("category=Finance");
            expect(call.url).not.toContain("q=");
        });

        it("searches by owner alone without a text term", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: FILTERS };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 200, body: { documents: [], page: 1, limit: 20, count: 0 } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            window.API.calls.length = 0;
            document.getElementById("search-owner-filter").value = "alice@example.com";
            document.getElementById("btn-search").click();
            await flush(window);

            const call = window.API.calls.find((entry) =>
                entry.url.startsWith("/api/documents?")
            );

            expect(call).toBeTruthy();
            expect(call.url).toContain("owner=alice%40example.com");
            expect(call.url).not.toContain("q=");
        });

        it("searches by date alone without a text term", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: FILTERS };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 200, body: { documents: [], page: 1, limit: 20, count: 0 } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            window.API.calls.length = 0;
            document.getElementById("search-from-filter").value = "2026-01-01";
            document.getElementById("search-to-filter").value = "2026-01-31";
            document.getElementById("btn-search").click();
            await flush(window);

            const call = window.API.calls.find((entry) =>
                entry.url.startsWith("/api/documents?")
            );

            expect(call).toBeTruthy();
            expect(call.url).toContain("from=2026-01-01");
            expect(call.url).toContain("to=2026-01-31");
            expect(call.url).not.toContain("q=");
        });

        it("combines every supported search filter", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: FILTERS };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 200, body: { documents: [], page: 1, limit: 20, count: 0 } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            window.API.calls.length = 0;
            document.getElementById("global-search-input").value = "plan";
            document.getElementById("search-category-filter").value = "Finance";
            document.getElementById("search-owner-filter").value = "alice@example.com";
            document.getElementById("search-from-filter").value = "2026-01-01";
            document.getElementById("search-to-filter").value = "2026-01-31";
            document.getElementById("btn-search").click();
            await flush(window);

            const call = window.API.calls.find((entry) =>
                entry.url.startsWith("/api/documents?")
            );

            expect(call).toBeTruthy();
            expect(call.url).toContain("q=plan");
            expect(call.url).toContain("category=Finance");
            expect(call.url).toContain("owner=alice%40example.com");
            expect(call.url).toContain("from=2026-01-01");
            expect(call.url).toContain("to=2026-01-31");
        });

        it("does not list every document when the search form is empty", async () => {
            const { window, document } = boot(signedIn("viewer"));
            await flush(window);

            window.API.calls.length = 0;
            document.getElementById("nav-search").click();
            await flush(window);

            expect(
                window.API.calls.some((entry) => entry.url.startsWith("/api/documents?"))
            ).toBe(false);
            expect(document.getElementById("search-results-tbody").textContent).toContain(
                "Enter a search term or choose a filter."
            );
            expect(document.getElementById("global-search-input").placeholder).toBe(
                "Search by document name or description…"
            );
        });

        it("sends the owner filter of Shared with me", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: FILTERS };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 200, body: { documents: [], page: 1, limit: 20, count: 0 } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("shared-search").value = "salary";
            document.getElementById("shared-owner-filter").value = "alice@example.com";

            document.getElementById("nav-shared").click();
            await flush(window);

            const call = window.API.calls
                .filter((entry) => entry.url.startsWith("/api/documents?"))
                .pop();

            expect(call).toBeTruthy();
            expect(call.url).toContain("shared=true");
            expect(call.url).toContain("q=salary");
            expect(call.url).toContain("owner=alice%40example.com");
        });
    });

    // ── The admin user actions ────────────────────────────────────────────────

    describe("9. The admin console calls the real endpoints", () => {
        it("creates a user with the chosen role and reports it", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (method === "POST" && url === "/api/admin/users") {
                    return {
                        status: 201,
                        body: {
                            message: "User created",
                            user: {
                                id: "66666666-6666-4666-8666-666666666666",
                                name: "Priya Nair",
                                email: "priya@example.com",
                                role: "viewer"
                            },
                            temporaryPassword: "abcdEFGH1234ijklMNOP"
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            document.getElementById("btn-add-user").click();
            document.getElementById("add-user-name").value = "Priya Nair";
            document.getElementById("add-user-email").value = "priya@example.com";
            document.getElementById("add-user-role").value = "viewer";

            document
                .getElementById("add-user-form")
                .dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
            await flush(window);

            const create = window.API.calls.find(
                (entry) => entry.method === "POST" && entry.url === "/api/admin/users"
            );
            expect(create).toBeTruthy();
            expect(create.body).toEqual({
                name: "Priya Nair",
                email: "priya@example.com",
                role: "viewer"
            });

            const success = document.getElementById("add-user-success");
            expect(success.textContent).toContain("Priya Nair was created as Viewer.");
            expect(success.textContent).toContain("abcdEFGH1234ijklMNOP");
        });

        it("disables an account with the documented body", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/users?")) {
                    return {
                        status: 200,
                        body: {
                            users: [
                                {
                                    id: USER.viewer.id,
                                    name: "John Doe",
                                    email: "john@example.com",
                                    role: "viewer",
                                    is_disabled: false
                                }
                            ],
                            total: 1
                        }
                    };
                }
                if (method === "PATCH" && url.includes("/disable")) {
                    return { status: 200, body: { message: "Account disabled" } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            const disableButton = Array.from(
                document.getElementById("admin-users-tbody").querySelectorAll("button")
            ).find((button) => button.textContent === "Disable");

            disableButton.click();
            await flush(window);

            const reason = "Account no longer requires access.";
            document.getElementById("confirm-reason").value = reason;
            document.getElementById("confirm-ok").click();
            await flush(window);

            const patch = window.API.calls.find(
                (entry) => entry.method === "PATCH" && entry.url.includes("/disable")
            );
            expect(patch).toBeTruthy();
            expect(patch.url).toBe(`/api/admin/users/${USER.viewer.id}/disable`);
            expect(patch.body).toEqual({ disabled: true, reason });
        });

        it("changes a role through the admin API", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/users?")) {
                    return {
                        status: 200,
                        body: {
                            users: [
                                {
                                    id: USER.viewer.id,
                                    name: "John Doe",
                                    email: "john@example.com",
                                    role: "viewer",
                                    is_disabled: false
                                }
                            ],
                            total: 1
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            const changeRoleButton = Array.from(
                document.getElementById("admin-users-tbody").querySelectorAll("button")
            ).find((button) => button.textContent === "Change role");

            changeRoleButton.click();
            await flush(window);

            const reason = "Promoted after the access review.";
            document.getElementById("role-select").value = "document_owner";
            document.getElementById("role-reason").value = reason;
            document
                .getElementById("role-form")
                .dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
            await flush(window);

            const patch = window.API.calls.find(
                (entry) => entry.method === "PATCH" && entry.url.includes("/role")
            );
            expect(patch).toBeTruthy();
            expect(patch.body).toEqual({ role: "document_owner", reason });
        });
    });

    // ── Admin users search and filters ─────────────────────────────────────────

    describe("9a. Admin users search, filters and states", () => {
        function userListCall(window) {
            return window.API.calls
                .filter((entry) => entry.url.startsWith("/api/admin/users?"))
                .slice(-1)[0];
        }

        function userListParams(window) {
            const call = userListCall(window);
            return new URLSearchParams(call.url.split("?")[1]);
        }

        const ADMIN_FILTER_RESPONSE = {
            users: [
                {
                    id: USER.document_owner.id,
                    name: "Alice Nair",
                    email: "alice@example.com",
                    role: "document_owner",
                    is_disabled: false,
                    created_at: "2026-01-01T00:00:00.000Z",
                    document_count: 2
                }
            ],
            total: 1,
            limit: 50,
            offset: 0,
            page: 1,
            pageSize: 50,
            hasMore: false
        };

        function handlerWithUsers(body) {
            return (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/users?")) {
                    return { status: 200, body };
                }
                return { status: 200, body: {} };
            };
        }

        it("does not show an Owner-to-Viewer role action for existing Document Owners", async () => {
            const { window, document } = boot(handlerWithUsers(ADMIN_FILTER_RESPONSE));
            await flush(window);
            document.getElementById("nav-admin-users").click();
            await flush(window);

            const labels = Array.from(
                document.getElementById("admin-users-tbody").querySelectorAll("button")
            ).map((button) => button.textContent);
            expect(labels).not.toContain("Change role");
            expect(labels).toContain("Disable");
        });

        it("debounces typing, trims the search, combines filters and clears them", async () => {
            const { window, document } = boot(handlerWithUsers(ADMIN_FILTER_RESPONSE));
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            const callsAfterLoad = window.API.calls.filter((entry) =>
                entry.url.startsWith("/api/admin/users?")
            ).length;
            const search = document.getElementById("admin-users-search");

            // Three quick input events must produce one request, after the
            // debounce delay, with the final trimmed value.
            search.value = "A";
            search.dispatchEvent(new window.Event("input", { bubbles: true }));
            search.value = "Al";
            search.dispatchEvent(new window.Event("input", { bubbles: true }));
            search.value = "  Alice  ";
            search.dispatchEvent(new window.Event("input", { bubbles: true }));

            await new Promise((resolve) => window.setTimeout(resolve, 360));
            await flush(window);

            const callsAfterSearch = window.API.calls.filter((entry) =>
                entry.url.startsWith("/api/admin/users?")
            ).length;
            expect(callsAfterSearch - callsAfterLoad).toBe(1);

            let params = userListParams(window);
            expect(params.get("search")).toBe("Alice");
            expect(params.get("role")).toBeNull();
            expect(params.get("status")).toBeNull();
            expect(params.get("offset")).toBe("0");
            expect(
                document.getElementById("admin-users-result-count").textContent
            ).toBe("1 matching user");

            // Changing one filter keeps the others.
            document.getElementById("admin-users-role-filter").value = "document_owner";
            document
                .getElementById("admin-users-role-filter")
                .dispatchEvent(new window.Event("change", { bubbles: true }));
            await flush(window);

            document.getElementById("admin-users-status-filter").value = "active";
            document
                .getElementById("admin-users-status-filter")
                .dispatchEvent(new window.Event("change", { bubbles: true }));
            await flush(window);

            params = userListParams(window);
            expect(params.get("search")).toBe("Alice");
            expect(params.get("role")).toBe("document_owner");
            expect(params.get("status")).toBe("active");

            document.getElementById("admin-users-clear-filters").click();
            await flush(window);

            params = userListParams(window);
            expect(params.get("search")).toBeNull();
            expect(params.get("role")).toBeNull();
            expect(params.get("status")).toBeNull();
            expect(document.getElementById("admin-users-search").value).toBe("");
            expect(document.getElementById("admin-users-role-filter").value).toBe("");
            expect(document.getElementById("admin-users-status-filter").value).toBe("");
            expect(
                document.getElementById("admin-users-result-count").textContent
            ).toBe("1 user");
        });

        it("shows a filter-aware empty state and matching count", async () => {
            const { window, document } = boot(
                handlerWithUsers({ users: [], total: 0, limit: 50, offset: 0 })
            );
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            expect(document.getElementById("admin-users-tbody").textContent).toContain(
                "No users have registered yet."
            );

            document.getElementById("admin-users-role-filter").value = "admin";
            document
                .getElementById("admin-users-role-filter")
                .dispatchEvent(new window.Event("change", { bubbles: true }));
            await flush(window);

            expect(document.getElementById("admin-users-tbody").textContent).toContain(
                "No users match your search and filters"
            );
            expect(document.getElementById("admin-users-tbody").textContent).toContain(
                "clear the filters"
            );
            expect(
                document.getElementById("admin-users-result-count").textContent
            ).toBe("No matching users");
            expect(document.getElementById("admin-users-pagination").textContent).toBe("");
        });

        it("shows an error state without breaking the page", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/users?")) {
                    return {
                        status: 500,
                        body: { message: "Unable to retrieve user list" }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            expect(document.getElementById("admin-users-tbody").textContent).toContain(
                "Unable to retrieve user list"
            );
            expect(
                document.getElementById("admin-users-result-count").textContent
            ).toBe("Unable to load users.");
        });

        it("keeps the active filters after disabling the targeted user", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.admin } };
                }
                if (url.startsWith("/api/admin/users?")) {
                    const body = {
                        users: [
                            {
                                id: USER.viewer.id,
                                name: "John Doe",
                                email: "john@example.com",
                                role: "viewer",
                                is_disabled: false
                            }
                        ],
                        total: 1
                    };
                    return { status: 200, body };
                }
                if (method === "PATCH" && url.includes("/disable")) {
                    return { status: 200, body: { message: "Account disabled" } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            const search = document.getElementById("admin-users-search");
            search.value = "John";
            search.dispatchEvent(
                new window.KeyboardEvent("keydown", {
                    key: "Enter",
                    bubbles: true,
                    cancelable: true
                })
            );
            document.getElementById("admin-users-role-filter").value = "viewer";
            document
                .getElementById("admin-users-role-filter")
                .dispatchEvent(new window.Event("change", { bubbles: true }));
            document.getElementById("admin-users-status-filter").value = "active";
            document
                .getElementById("admin-users-status-filter")
                .dispatchEvent(new window.Event("change", { bubbles: true }));
            await flush(window);

            const disableButton = Array.from(
                document.getElementById("admin-users-tbody").querySelectorAll("button")
            ).find((button) => button.textContent === "Disable");
            expect(disableButton).toBeTruthy();

            disableButton.click();
            await flush(window);
            document.getElementById("confirm-reason").value =
                "Account no longer requires access.";
            document.getElementById("confirm-ok").click();
            await flush(window);

            const patch = window.API.calls.find(
                (entry) => entry.method === "PATCH" && entry.url.includes("/disable")
            );
            expect(patch.url).toBe(`/api/admin/users/${USER.viewer.id}/disable`);

            const params = userListParams(window);
            expect(params.get("search")).toBe("John");
            expect(params.get("role")).toBe("viewer");
            expect(params.get("status")).toBe("active");
        });
    });

    // ── Modal focus handling ──────────────────────────────────────────────────

    describe("10. Dialogs manage the focus", () => {
        it("moves the focus into the dialog and back to the trigger", async () => {
            const { window, document } = boot(signedIn("admin"));
            await flush(window);

            document.getElementById("nav-admin-users").click();
            await flush(window);

            const trigger = document.getElementById("btn-add-user");
            trigger.focus();
            trigger.click();
            await flush(window);

            expect(visible(document.getElementById("add-user-modal"))).toBe(true);
            expect(document.activeElement).toBe(document.getElementById("add-user-name"));

            document.dispatchEvent(new window.KeyboardEvent("keydown", { key: "Escape" }));
            await flush(window);

            expect(visible(document.getElementById("add-user-modal"))).toBe(false);
            expect(document.activeElement).toBe(trigger);
        });
    });

    // ── The ten Viewer screens of the v3 design ───────────────────────────────

    describe("11. The Viewer screens of the v3 design", () => {
        const SHARED_DOCS = [
            {
                id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                name: "marketing-plan.pdf",
                category: "Work",
                owner_email: "alice@example.com",
                file_size: 2516582,
                content_type: "application/pdf",
                original_filename: "marketing-plan.pdf",
                created_at: "2026-10-01T00:00:00.000Z",
                shared_at: "2026-10-20T00:00:00.000Z",
                access_level: "read"
            },
            {
                id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                name: "team-image.png",
                category: "Work",
                owner_email: "john@example.com",
                file_size: 2516582,
                content_type: "image/png",
                original_filename: "team-image.png",
                created_at: "2026-10-02T00:00:00.000Z",
                shared_at: "2026-10-18T00:00:00.000Z",
                access_level: "edit"
            }
        ];

        /**
         * A handler that serves a signed-in account and its documents.
         *
         * @param {object[]} documents
         * @param {string} [role]
         * @param {Function} [extra] answers anything the defaults do not
         */
        function withDocuments(documents, role, extra) {
            const user = USER[role || "viewer"];

            return (method, url, body) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user } };
                }
                if (url.startsWith("/api/documents/filters")) {
                    return { status: 200, body: FILTERS };
                }
                if (url.startsWith("/api/documents?")) {
                    return {
                        status: 200,
                        body: { documents, page: 1, limit: 20, count: documents.length }
                    };
                }

                const single = /^\/api\/documents\/([^/?]+)$/.exec(url);
                if (method === "GET" && single) {
                    const doc = documents.find((entry) => entry.id === single[1]);
                    return doc
                        ? { status: 200, body: { document: doc } }
                        : { status: 404, body: { message: "Document not found" } };
                }
                if (/^\/api\/documents\/[^/]+\/audit$/.test(url)) {
                    return { status: 200, body: { logs: [] } };
                }
                if (/^\/api\/documents\/[^/]+\/permissions$/.test(url)) {
                    return { status: 200, body: { permissions: [] } };
                }
                if (extra) {
                    const answered = extra(method, url, body);
                    if (answered) return answered;
                }
                return { status: 200, body: {} };
            };
        }

        /** The buttons of a table row, by their label. */
        function actionsOf(row) {
            return Array.from(row.querySelectorAll("td.td-actions button")).map(
                (button) => button.textContent
            );
        }

        /** Opens Shared with me from the Viewer dashboard. */
        async function openShared(window, document) {
            await flush(window);
            document.getElementById("nav-shared").click();
            await flush(window);
        }

        it("explains an empty Shared-with-me list without counting anything", async () => {
            const { window, document } = boot(withDocuments([]));
            await openShared(window, document);

            const tbody = document.getElementById("shared-tbody");
            expect(tbody.textContent).toContain("No documents shared with you");
            expect(tbody.textContent).toContain("An owner must grant you access first.");
        });

        it("explains an empty search without revealing hidden documents", async () => {
            const { window, document } = boot(withDocuments([]));
            await flush(window);

            document.getElementById("global-search-input").value = "payroll";
            document.getElementById("btn-search").click();
            await flush(window);

            const tbody = document.getElementById("search-results-tbody");
            expect(tbody.textContent).toContain("No documents found");
            expect(tbody.textContent).toContain(
                "Only documents you are authorized to discover are searched."
            );
        });

        it("offers Download on every shared row and Edit only on an Edit grant", async () => {
            const { window, document } = boot(withDocuments(SHARED_DOCS));
            await openShared(window, document);

            const rows = document.querySelectorAll("#shared-tbody tr");
            expect(rows.length).toBe(2);
            expect(actionsOf(rows[0])).toEqual(["Open", "Download"]);
            expect(actionsOf(rows[1])).toEqual(["Open", "Download", "Edit"]);
        });

        it("hides the Owner-only search columns from a Viewer", async () => {
            const { window, document } = boot(withDocuments(SHARED_DOCS));
            await flush(window);

            document.getElementById("global-search-input").value = "plan";
            document.getElementById("btn-search").click();
            await flush(window);

            expect(visible(document.getElementById("search-th-name"))).toBe(true);
            expect(visible(document.getElementById("search-th-owner"))).toBe(true);
            expect(visible(document.getElementById("search-th-access"))).toBe(true);
            expect(visible(document.getElementById("search-th-category"))).toBe(false);
            expect(visible(document.getElementById("search-th-uploaded"))).toBe(false);

            const row = document.querySelector("#search-results-tbody tr");
            expect(row.querySelector('td[data-col="access"]').textContent).toBe("Read");
            expect(visible(row.querySelector('td[data-col="category"]'))).toBe(false);
            expect(visible(row.querySelector('td[data-col="uploaded"]'))).toBe(false);
            expect(actionsOf(row)).toEqual(["Open"]);
        });

        it("shows a Document Owner the Category and Uploaded columns in Search", async () => {
            const { window, document } = boot(withDocuments(SHARED_DOCS, "document_owner"));
            await flush(window);

            document.getElementById("nav-search").click();
            await flush(window);

            document.getElementById("global-search-input").value = "plan";
            document.getElementById("btn-search").click();
            await flush(window);

            expect(visible(document.getElementById("search-th-category"))).toBe(true);
            expect(visible(document.getElementById("search-th-uploaded"))).toBe(true);
            expect(visible(document.getElementById("search-th-access"))).toBe(false);

            const row = document.querySelector("#search-results-tbody tr");
            expect(visible(row.querySelector('td[data-col="category"]'))).toBe(true);
            expect(visible(row.querySelector('td[data-col="access"]'))).toBe(false);
        });

        it("labels the access list of a Read grant the way the design does", async () => {
            const { window, document } = boot(withDocuments(SHARED_DOCS));
            await openShared(window, document);

            const openButton = document
                .querySelectorAll("#shared-tbody tr")[0]
                .querySelectorAll("td.td-actions button")[0];
            openButton.click();
            await flush(window);

            expect(document.getElementById("detail-access-description").textContent).toBe(
                "Your access: Read"
            );

            const caps = Array.from(
                document.querySelectorAll("#detail-access-caps li")
            ).map((item) => item.textContent);
            expect(caps).toEqual([
                "Open and download",
                "Edit (needs an Edit grant)",
                "Share",
                "Delete"
            ]);

            const items = document.querySelectorAll("#detail-access-caps li");
            expect(items[0].className).toBe("allowed");
            expect(items[1].className).toBe("denied");
            expect(items[2].className).toBe("denied");
            expect(items[3].className).toBe("denied");

            const meta = document.getElementById("detail-meta").textContent;
            expect(meta).toContain("Shared with you");
            expect(meta).not.toContain("Original file");
        });

        it("labels the access list of an Edit grant the way the design does", async () => {
            const { window, document } = boot(withDocuments(SHARED_DOCS));
            await openShared(window, document);

            const editRow = document.querySelectorAll("#shared-tbody tr")[1];
            const openButton = Array.from(editRow.querySelectorAll("button")).find(
                (button) => button.textContent === "Open"
            );
            openButton.click();
            await flush(window);

            const caps = Array.from(
                document.querySelectorAll("#detail-access-caps li")
            ).map((item) => item.textContent);
            expect(caps).toEqual([
                "Open and download",
                "Edit this document",
                "Share",
                "Delete"
            ]);

            const actions = Array.from(
                document.querySelectorAll("#detail-actions button")
            ).map((button) => button.textContent);
            expect(actions).toEqual(["Download", "Edit"]);
        });

        it("shows the stored file and the Edit-grant policy on the edit screen", async () => {
            const { window, document } = boot(withDocuments(SHARED_DOCS));
            await openShared(window, document);

            const row = document.querySelectorAll("#shared-tbody tr")[1];
            const editButton = Array.from(row.querySelectorAll("button")).find(
                (button) => button.textContent === "Edit"
            );
            editButton.click();
            await flush(window);

            expect(document.getElementById("edit-current-file").textContent).toBe(
                "team-image.png · 2.4 MB"
            );
            expect(document.getElementById("edit-file-hint").textContent).toBe(
                "PDF, JPEG or PNG, up to 5 MB. The server validates every file. Allowed because you hold an Edit grant."
            );
        });

        it("shows the owner policy when the owner edits an own document", async () => {
            const own = Object.assign({}, SHARED_DOCS[1], { access_level: "owner" });
            const { window, document } = boot(withDocuments([own], "document_owner"));
            await flush(window);

            document.getElementById("nav-documents").click();
            await flush(window);

            const editButton = Array.from(
                document.querySelector("#documents-tbody").querySelectorAll("button")
            ).find((button) => button.textContent === "Edit");
            editButton.click();
            await flush(window);

            expect(document.getElementById("edit-file-hint").textContent).toBe(
                "PDF, JPEG or PNG, up to 5 MB. The server validates every file. Changes are written to Activity."
            );
        });

        it("confirms a save only after the server confirmed it", async () => {
            const saved = Object.assign({}, SHARED_DOCS[1], { name: "team-image.png" });

            const handler = withDocuments(SHARED_DOCS, "viewer", (method, url) => {
                if (method === "PUT" && url === "/api/documents/" + SHARED_DOCS[1].id) {
                    return { status: 200, body: { message: "Document updated", document: saved } };
                }
                return null;
            });

            const { window, document } = boot(handler);
            await openShared(window, document);

            const row = document.querySelectorAll("#shared-tbody tr")[1];
            const editButton = Array.from(row.querySelectorAll("button")).find(
                (button) => button.textContent === "Edit"
            );
            editButton.click();
            await flush(window);

            document.getElementById("edit-name").value = "team-image.png";
            document.getElementById("edit-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window, 8);

            const put = window.API.calls.find((entry) => entry.method === "PUT");
            expect(put).toBeTruthy();

            expect(visible(document.getElementById("app-banner"))).toBe(true);
            expect(document.getElementById("app-banner-text").textContent).toBe(
                "The server saved your changes to team-image.png."
            );
            expect(
                document.getElementById("app-banner").classList.contains("app-banner-success")
            ).toBe(true);
            expect(document.getElementById("view-doc-detail").classList.contains("active")).toBe(
                true
            );
        });

        it("names the file the server refused and keeps the current file", async () => {
            const handler = withDocuments(SHARED_DOCS, "viewer", (method, url) => {
                if (method === "PUT" && url === "/api/documents/" + SHARED_DOCS[1].id) {
                    return {
                        status: 415,
                        body: { message: "Only valid PDF, JPEG, and PNG files are allowed" }
                    };
                }
                return null;
            });

            const { window, document } = boot(handler);
            await openShared(window, document);

            const row = document.querySelectorAll("#shared-tbody tr")[1];
            const editButton = Array.from(row.querySelectorAll("button")).find(
                (button) => button.textContent === "Edit"
            );
            editButton.click();
            await flush(window);

            const input = document.getElementById("edit-file");
            const file = new window.File(["not really a pdf"], "report.pdf", {
                type: "application/pdf"
            });
            Object.defineProperty(input, "files", { value: [file], configurable: true });

            document.getElementById("edit-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window, 8);

            expect(document.getElementById("edit-file-error").textContent).toBe(
                "report.pdf: only PDF, JPEG and PNG are accepted."
            );
            expect(document.getElementById("app-banner-text").textContent).toBe(
                "The server rejected the replacement. The current file was not changed."
            );

            // The stored file is still the one that was there before.
            expect(document.getElementById("edit-current-file").textContent).toBe(
                "team-image.png · 2.4 MB"
            );
        });

        it("refuses an obviously wrong file before it is uploaded", async () => {
            const { window, document } = boot(withDocuments(SHARED_DOCS));
            await openShared(window, document);

            const row = document.querySelectorAll("#shared-tbody tr")[1];
            const editButton = Array.from(row.querySelectorAll("button")).find(
                (button) => button.textContent === "Edit"
            );
            editButton.click();
            await flush(window);

            const input = document.getElementById("edit-file");
            const file = new window.File(["x"], "report.docx", {
                type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            });
            Object.defineProperty(input, "files", { value: [file], configurable: true });

            document.getElementById("edit-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window, 8);

            expect(document.getElementById("edit-file-error").textContent).toBe(
                "report.docx: only PDF, JPEG and PNG are accepted."
            );
            expect(document.getElementById("app-banner-text").textContent).toBe(
                "The server rejected the replacement. The current file was not changed."
            );
            expect(window.API.calls.some((entry) => entry.method === "PUT")).toBe(false);
        });

        it("shows the download-failed banner when the server returns no file", async () => {
            const handler = withDocuments(SHARED_DOCS, "viewer", (method, url) => {
                if (url.endsWith("/download")) {
                    return { status: 500, body: { message: "Internal error" } };
                }
                return null;
            });

            const { window, document } = boot(handler);
            await openShared(window, document);

            const downloadButton = Array.from(
                document.querySelectorAll("#shared-tbody tr")[0].querySelectorAll("button")
            ).find((button) => button.textContent === "Download");
            downloadButton.click();
            await flush(window);

            const banner = document.getElementById("app-banner");
            expect(visible(banner)).toBe(true);
            expect(banner.classList.contains("app-banner-error")).toBe(true);
            expect(document.getElementById("app-banner-text").textContent).toBe(
                "Download failed. The server did not return the file. Try again."
            );
        });

        it("opens Document not found when a download is refused", async () => {
            const handler = withDocuments(SHARED_DOCS, "viewer", (method, url) => {
                if (url.endsWith("/download")) {
                    return { status: 404, body: { message: "Document not found" } };
                }
                return null;
            });

            const { window, document } = boot(handler);
            await openShared(window, document);

            const downloadButton = Array.from(
                document.querySelectorAll("#shared-tbody tr")[0].querySelectorAll("button")
            ).find((button) => button.textContent === "Download");
            downloadButton.click();
            await flush(window);

            expect(document.getElementById("view-doc-not-found").classList.contains("active")).toBe(
                true
            );
            expect(visible(document.getElementById("app-banner"))).toBe(false);
            expect(document.getElementById("not-found-title").textContent).toBe(
                "Document not found"
            );
        });

        it("opens Document not found when a document is gone, with no form left", async () => {
            // The grant is revoked between opening the edit form and saving:
            // the server answers 404 and no editable form may survive.
            const handler = withDocuments(SHARED_DOCS, "viewer", (method, url) => {
                if (method === "PUT" && url === "/api/documents/" + SHARED_DOCS[1].id) {
                    return { status: 404, body: { message: "Document not found" } };
                }
                return null;
            });

            const { window, document } = boot(handler);
            await openShared(window, document);

            const row = document.querySelectorAll("#shared-tbody tr")[1];
            const editButton = Array.from(row.querySelectorAll("button")).find(
                (button) => button.textContent === "Edit"
            );
            editButton.click();
            await flush(window);

            expect(document.getElementById("view-doc-edit").classList.contains("active")).toBe(true);
            expect(document.getElementById("edit-doc-id").value).toBe(SHARED_DOCS[1].id);

            document.getElementById("edit-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window, 8);

            const notFound = document.getElementById("view-doc-not-found");
            expect(notFound.classList.contains("active")).toBe(true);

            // Nothing is left that could be saved again.
            expect(document.getElementById("edit-doc-id").value).toBe("");
            expect(document.getElementById("edit-name").value).toBe("");
            expect(document.getElementById("edit-current-file").textContent).toBe("—");
            expect(notFound.querySelectorAll("form").length).toBe(0);

            // And the screen offers both ways back.
            document.getElementById("btn-notfound-search").click();
            await flush(window);
            expect(document.getElementById("view-search").classList.contains("active")).toBe(true);
        });

        it("offers the two ways back from the not-found screen", async () => {
            const { window, document } = boot(signedIn("viewer"));
            await flush(window);
            expect(document.getElementById("btn-notfound-shared").textContent).toBe(
                "Back to Shared with me"
            );
            expect(document.getElementById("btn-notfound-search").textContent).toBe("Go to Search");
            expect(document.getElementById("not-found-title").textContent).toBe("Document not found");
            expect(document.getElementById("view-doc-not-found").textContent).toContain(
                "It may not exist, or you may not have access. The message is the same either way."
            );
            expect(document.getElementById("view-doc-not-found").textContent).toContain(
                "This attempt was recorded."
            );
        });

        it("shows the ended-session banner when the session is gone", async () => {
            const handler = (method, url) => {
                if (url.startsWith("/api/auth/me")) {
                    return { status: 200, body: { user: USER.viewer } };
                }
                if (url.startsWith("/api/documents?")) {
                    return { status: 401, body: { message: "Authentication required" } };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);
            await flush(window);

            document.getElementById("nav-shared").click();
            await flush(window);

            const banner = document.getElementById("auth-banner");
            expect(visible(banner)).toBe(true);
            expect(banner.classList.contains("auth-banner-warning")).toBe(true);
            expect(document.getElementById("auth-banner-text").textContent).toBe(
                "Your session has ended. Sign in again to continue."
            );
        });

        it("shows the disabled-account banner in error colours", async () => {
            const handler = (method, url) => {
                if (url === "/api/auth/login") {
                    return {
                        status: 403,
                        body: {
                            message: "This account is disabled. Contact an administrator.",
                            code: "ACCOUNT_DISABLED"
                        }
                    };
                }
                return { status: 200, body: {} };
            };

            const { window, document } = boot(handler);

            document.getElementById("login-email").value = "arjun@example.com";
            document.getElementById("login-password").value = "StrongTestPassword!2026";
            document.getElementById("login-form").dispatchEvent(
                new window.Event("submit", { bubbles: true, cancelable: true })
            );
            await flush(window);

            const banner = document.getElementById("auth-banner");
            expect(visible(banner)).toBe(true);
            expect(banner.classList.contains("auth-banner-error")).toBe(true);
            expect(document.getElementById("auth-banner-text").textContent).toBe(
                "This account is disabled. Contact an administrator."
            );
        });
    });
});
