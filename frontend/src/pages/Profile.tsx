import { useState, useEffect } from "react";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { User, Save, Copy, Check } from "lucide-react";
import DashboardLayout from "@/components/DashboardLayout";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer } from "@/components/PageParts";

const Profile = () => {
  const { user, userRole } = useAuth();
  const { toast } = useToast();
  const [loading, setLoading] = useState(false);
  const [fullName, setFullName] = useState("");
  const [studentUid, setStudentUid] = useState("");
  const [email, setEmail] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (user) {
      fetchProfile();
    }
  }, [user]);

  const fetchProfile = async () => {
    if (!user) return;

    try {
      const { data, error } = await supabase
        .from("profiles")
        .select("*")
        .eq("id", user.id)
        .single();

      if (error) throw error;

      setFullName(data.full_name || "");
      setStudentUid(data.student_uid || "");
      setEmail(data.email || "");
    } catch (error: any) {
      console.error("Error fetching profile:", error);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;

    setLoading(true);
    try {
      // Deliberately sends `full_name` only. The Student UID is issued once by
      // the server at registration and is not part of the update payload at
      // all — the server rejects any write naming `student_uid`, so including
      // it here would turn every save into a 403.
      const { error } = await supabase
        .from("profiles")
        .update({ full_name: fullName })
        .eq("id", user.id);

      if (error) throw error;

      toast({
        title: "Success",
        description: "Profile updated successfully",
      });
    } catch (error: any) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to update your profile"),
        variant: "destructive",
      });
    } finally {
      setLoading(false);
    }
  };

  const copyUid = async () => {
    if (!studentUid) return;
    try {
      await navigator.clipboard.writeText(studentUid);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast({
        title: "Could not copy",
        description: "Copy the Student UID manually.",
        variant: "destructive",
      });
    }
  };

  // Providers live in the Provider Panel; render the profile inside that shell
  // for them so opening "My Profile" from the panel does not switch layouts.
  const Layout = userRole === "certificate_provider" ? ProviderLayout : DashboardLayout;

  return (
    <Layout>
      <PageContainer>
        <Card className="max-w-2xl mx-auto">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <User className="h-5 w-5" />
              Profile Settings
            </CardTitle>
            <CardDescription>
              Update your profile information
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleSubmit} className="space-y-6">
              <div className="space-y-2">
                <Label htmlFor="fullName">Full Name</Label>
                <Input
                  id="fullName"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Enter your full name"
                  required
                />
              </div>

              {userRole === 'student' && (
                <div className="space-y-2">
                  <Label htmlFor="studentUid">Student UID</Label>
                  <div className="flex gap-2">
                    <Input
                      id="studentUid"
                      value={studentUid}
                      readOnly
                      disabled
                      className="bg-muted font-mono"
                    />
                    {studentUid && (
                      <Button
                        type="button"
                        variant="outline"
                        size="icon"
                        onClick={copyUid}
                        aria-label="Copy Student UID"
                        title="Copy Student UID"
                      >
                        {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                      </Button>
                    )}
                  </div>
                  {studentUid ? (
                    <p className="text-sm text-muted-foreground">
                      Issued automatically when your account was created, and permanent.
                      Certificate providers use this UID to issue certificates to you, so it
                      cannot be changed or regenerated.
                    </p>
                  ) : (
                    <p className="text-sm text-muted-foreground">
                      No Student UID has been issued to this account yet. Contact an
                      administrator — a certificate cannot be issued to a student without one.
                    </p>
                  )}
                </div>
              )}

              <div className="space-y-2">
                <Label htmlFor="email">Email</Label>
                <Input
                  id="email"
                  value={email}
                  disabled
                  className="bg-muted"
                />
                <p className="text-sm text-muted-foreground">
                  Email cannot be changed
                </p>
              </div>

              <Button type="submit" className="w-full" disabled={loading}>
                <Save className="h-4 w-4 mr-2" />
                {loading ? "Saving..." : "Save Changes"}
              </Button>
            </form>
          </CardContent>
        </Card>
      </PageContainer>
    </Layout>
  );
};

export default Profile;
