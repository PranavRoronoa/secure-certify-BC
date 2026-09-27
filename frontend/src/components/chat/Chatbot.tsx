import { useAuth } from "@/contexts/AuthContext";
import ChatWindow from "./ChatWindow";

/**
 * The certificate assistant widget.
 *
 * Renders nothing for a signed-out visitor: POST /api/chat requires a valid
 * token, so showing an assistant that could only ever return 401 would be a
 * worse experience than showing nothing. This is the same rule the rest of the
 * app follows for authenticated features (see ProtectedRoute) — the difference
 * is that this hides in place instead of redirecting, because it is an ambient
 * helper rather than a page.
 */
const Chatbot = () => {
  const { user, loading } = useAuth();

  if (loading || !user) return null;

  return <ChatWindow resetKey={user.id} />;
};

export default Chatbot;
