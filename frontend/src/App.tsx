import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import { AuthProvider } from "@/contexts/AuthContext";
import Index from "./pages/Index";
import Auth from "./pages/Auth";
import Dashboard from "./pages/Dashboard";
import Certificates from "./pages/Certificates";
import AccessRequests from "./pages/AccessRequests";
import VerifyCertificate from "./pages/VerifyCertificate";
import CertificateVerification from "./pages/CertificateVerification";
import ManageUsers from "./pages/ManageUsers";
import RequestAccess from "./pages/RequestAccess";
import Profile from "./pages/Profile";
import NotFound from "./pages/NotFound";
import TrackCertificate from "./pages/TrackCertificate";
import TrackingDashboard from "./pages/TrackingDashboard";
import ProtectedRoute from "./components/ProtectedRoute";
import ProviderRedirect from "./components/ProviderRedirect";
import Chatbot from "./components/chat/Chatbot";
import ProviderDashboard from "./pages/provider/ProviderDashboard";
import ProviderIssueCertificate from "./pages/provider/ProviderIssueCertificate";
import ProviderCertificates from "./pages/provider/ProviderCertificates";
import ProviderCertificateDetails from "./pages/provider/ProviderCertificateDetails";
import ProviderVerification from "./pages/provider/ProviderVerification";
import ProviderRevocations from "./pages/provider/ProviderRevocations";
import ProviderAuditHistory from "./pages/provider/ProviderAuditHistory";
import ProviderSettings from "./pages/provider/ProviderSettings";

const queryClient = new QueryClient();

const App = () => (
  <QueryClientProvider client={queryClient}>
    <TooltipProvider>
      <Toaster />
      <BrowserRouter>
        <AuthProvider>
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
