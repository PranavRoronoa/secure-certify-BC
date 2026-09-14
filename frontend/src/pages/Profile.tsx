import { useState, useEffect } from "react";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { User, Save } from "lucide-react";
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
      const updateData: any = {
        full_name: fullName,
      };
      
      // Only update student_uid for students
      if (userRole === 'student') {
        updateData.student_uid = studentUid;
      }

      const { error } = await supabase
        .from("profiles")
        .update(updateData)
        .eq("id", user.id);

      if (error) throw error;

      toast({
        title: "Success",
        description: "Profile updated successfully",
      });
    } catch (error: any) {
      const message = getErrorMessage(error, "Failed to update your profile");
      const isUidConflict = /student uid is already in use/i.test(message);
      toast({
        title: isUidConflict ? "Student UID already in use" : "Error",
        description: isUidConflict
          ? "Another account is already registered with that Student UID. Please choose a different one."
          : message,
        variant: "destructive",
      });
    } finally {
      setLoading(false);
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
                  <Input
                    id="studentUid"
                    value={studentUid}
                    onChange={(e) => setStudentUid(e.target.value)}
                    placeholder="Enter your unique student identifier"
                    required
                  />
                  <p className="text-sm text-muted-foreground">
                    Certificate providers will use this UID to issue certificates to you
                  </p>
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
