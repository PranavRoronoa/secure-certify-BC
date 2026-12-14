import { lazy, Suspense } from "react";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import { AuthProvider } from "@/contexts/AuthContext";
import Index from "./pages/Index";
import Auth from "./pages/Auth";
import NotFound from "./pages/NotFound";
import { LoadingState } from "@/components/PageParts";
import ProtectedRoute from "./components/ProtectedRoute";
import ProviderRedirect from "./components/ProviderRedirect";
import Chatbot from "./components/chat/Chatbot";

// Screens load when first visited, so the sign-in path does not ship charts, the scanner or the panels.
const Dashboard = lazy(() => import("./pages/Dashboard"));
const Certificates = lazy(() => import("./pages/Certificates"));
const AccessRequests = lazy(() => import("./pages/AccessRequests"));
const VerifyCertificate = lazy(() => import("./pages/VerifyCertificate"));
const CertificateVerification = lazy(() => import("./pages/CertificateVerification"));
const ManageUsers = lazy(() => import("./pages/ManageUsers"));
const RequestAccess = lazy(() => import("./pages/RequestAccess"));
const Profile = lazy(() => import("./pages/Profile"));
const TrackCertificate = lazy(() => import("./pages/TrackCertificate"));
const TrackingDashboard = lazy(() => import("./pages/TrackingDashboard"));
const SecurityCenter = lazy(() => import("./pages/security/SecurityCenter"));
const BlockchainDemo = lazy(() => import("./pages/blockchain/BlockchainDemo"));
const ProviderDashboard = lazy(() => import("./pages/provider/ProviderDashboard"));
const ProviderIssueCertificate = lazy(() => import("./pages/provider/ProviderIssueCertificate"));
const ProviderCertificates = lazy(() => import("./pages/provider/ProviderCertificates"));
const ProviderCertificateDetails = lazy(() => import("./pages/provider/ProviderCertificateDetails"));
const ProviderVerification = lazy(() => import("./pages/provider/ProviderVerification"));
const ProviderRevocations = lazy(() => import("./pages/provider/ProviderRevocations"));
const ProviderAuditHistory = lazy(() => import("./pages/provider/ProviderAuditHistory"));
const ProviderSettings = lazy(() => import("./pages/provider/ProviderSettings"));

const queryClient = new QueryClient();

const App = () => (
  <QueryClientProvider client={queryClient}>
    <TooltipProvider>
      <Toaster />
      {/* startTransition keeps the current screen up while the next one loads. */}
      <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <AuthProvider>
          <Suspense fallback={<div className="min-h-screen"><LoadingState label="Loading…" /></div>}>
            <Routes>
              <Route path="/" element={<Index />} />
              <Route path="/auth" element={<Auth />} />
              {/*
                Public certificate tracking. Unauthenticated on purpose: a verifier
                holding the document and its QR token is exactly the audience this
                page exists for. What the endpoint will return is still gated on the
                token (or an authorised session) — see server/routes/certificateTracking.js.
              */}
              <Route path="/track" element={<TrackCertificate />} />
              {/*
                Certificate providers live entirely in the Provider Panel. These
                shared/legacy routes send a provider to the matching panel page
                (ProviderRedirect) so they never bounce into the generic dashboard
                shell; other roles keep the shared page unchanged.
              */}
              <Route
                path="/dashboard"
                element={
                  <ProtectedRoute>
                    <ProviderRedirect to="/provider">
                      <Dashboard />
                    </ProviderRedirect>
                  </ProtectedRoute>
                }
              />
              <Route
                path="/dashboard/certificates"
                element={
                  <ProtectedRoute>
                    <ProviderRedirect to="/provider/certificates">
                      <Certificates />
                    </ProviderRedirect>
                  </ProtectedRoute>
                }
              />
              <Route path="/dashboard/requests" element={<ProtectedRoute><AccessRequests /></ProtectedRoute>} />
              <Route
                path="/dashboard/request-access"
                element={
                  <ProtectedRoute requiredRole="interviewer">
                    <RequestAccess />
                  </ProtectedRoute>
                }
              />
              {/*
                Intentionally NOT wrapped in ProtectedRoute. Certificate verification
                is a public capability: anyone who scans a QR code (an employer, another
                institution) must be able to verify without an account. VerifyCertificate
                renders a public, sidebar-free layout with token-based verification only
                when there is no session, and the full authenticated experience
                (including the account-only manual UID search) when there is one.
              */}
              <Route path="/dashboard/verify" element={<VerifyCertificate />} />
              {/*
                AI-assisted upload verification. Authenticated (any role): the
                upload runs OCR + an AI extraction and is rate-limited per user.
                The verdict is computed server-side from the certificate record,
                SHA-256 integrity, the local ledger and the lifecycle — never by AI.
              */}
              <Route path="/dashboard/ai-verify" element={<ProtectedRoute><CertificateVerification /></ProtectedRoute>} />
              {/*
                The student directory. Shared by two roles rather than duplicated:
                for an admin it is the account-management surface (every account,
                assignable roles), and for an interviewer it is a lookup they need
                in order to request access to a student's certificates. The
                server — not this route — is what scopes each of them, and it
                pins an interviewer to student accounts.
              */}
              <Route
                path="/dashboard/users"
                element={
                  <ProtectedRoute requiredRoles={["student_admin", "interviewer"]}>
                    <ManageUsers />
                  </ProtectedRoute>
                }
              />
              <Route path="/dashboard/profile" element={<ProtectedRoute><Profile /></ProtectedRoute>} />
              {/* Coordinator only. The API enforces the same rule. */}
              <Route path="/dashboard/security" element={<ProtectedRoute requiredRole="student_admin"><SecurityCenter /></ProtectedRoute>} />
              <Route path="/dashboard/blockchain-demo" element={<ProtectedRoute><BlockchainDemo /></ProtectedRoute>} />
              {/*
                Tracking dashboard. Open to every signed-in role on purpose: the
                server decides what each caller may see. An interviewer gets the
                certificate set they hold a grant on, a provider what they issued,
                a student their own.
              */}
              <Route path="/dashboard/tracking" element={<ProtectedRoute><TrackingDashboard /></ProtectedRoute>} />

              {/*
                Certificate Provider Panel — a provider-only area. Every provider
                page is a distinct fail-closed route gated on the certificate_provider
                role; the shared ProviderLayout draws the panel sidebar.
              */}
              <Route path="/provider" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderDashboard /></ProtectedRoute>} />
              <Route path="/provider/issue" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderIssueCertificate /></ProtectedRoute>} />
              <Route path="/provider/certificates" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderCertificates /></ProtectedRoute>} />
              <Route path="/provider/certificates/:id" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderCertificateDetails /></ProtectedRoute>} />
              <Route path="/provider/verification" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderVerification /></ProtectedRoute>} />
              <Route path="/provider/revocations" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderRevocations /></ProtectedRoute>} />
              <Route path="/provider/audit" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderAuditHistory /></ProtectedRoute>} />
              <Route path="/provider/settings" element={<ProtectedRoute requiredRole="certificate_provider"><ProviderSettings /></ProtectedRoute>} />
              {/*
                The same tracking dashboard as /dashboard/tracking, under the
                provider panel. Two URLs, one page: the page picks its own shell
                from the role, so a provider following a tracking link stays in the
                panel instead of being redirected away from the page they asked for.
              */}
              <Route path="/provider/tracking" element={<ProtectedRoute requiredRole="certificate_provider"><TrackingDashboard /></ProtectedRoute>} />

              <Route path="*" element={<NotFound />} />
            </Routes>
          </Suspense>
          {/*
            Certificate assistant. Mounted once here, inside AuthProvider, so it
            follows the signed-in user across the student and provider shells. It
            renders nothing while signed out, and clears its transcript whenever
            the account changes.
          */}
          <Chatbot />
        </AuthProvider>
      </BrowserRouter>
    </TooltipProvider>
  </QueryClientProvider>
);

export default App;
