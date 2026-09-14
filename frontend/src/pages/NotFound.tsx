import { Link, useLocation } from "react-router-dom";
import { FileQuestion, ArrowLeft, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const NotFound = () => {
  const location = useLocation();

  return (
    <div className="min-h-screen flex items-center justify-center bg-background p-4">
      <Card className="w-full max-w-md">
        <CardHeader>
          <div className="h-12 w-12 rounded-lg bg-muted flex items-center justify-center mb-2">
            <FileQuestion className="h-6 w-6 text-muted-foreground" />
          </div>
          <CardTitle>Page not found</CardTitle>
          <CardDescription>
            We couldn&apos;t find{" "}
            <span className="font-mono text-xs bg-muted px-1.5 py-0.5 rounded break-all">
              {location.pathname}
            </span>
            . It may have been moved, or the link may be incorrect.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col sm:flex-row gap-2">
          <Button asChild>
            <Link to="/">
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back to home
            </Link>
          </Button>
          <Button asChild variant="outline">
            <Link to="/dashboard/verify">
              <ShieldCheck className="h-4 w-4 mr-2" />
              Verify a certificate
            </Link>
          </Button>
        </CardContent>
      </Card>
    </div>
  );
};

export default NotFound;
