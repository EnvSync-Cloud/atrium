package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/spf13/cobra"
)

func orgCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "org",
		Short: "Organization management",
	}
	cmd.AddCommand(orgCreateCmd(), orgDomainCmd(), orgMemberCmd(), orgDeleteCmd(), orgRemoveMemberCmd(), orgMemberRoleCmd())
	return cmd
}

func orgCreateCmd() *cobra.Command {
	var name, slug, domain, logoURL string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create an organization",
		RunE: func(cmd *cobra.Command, args []string) error {
			body := map[string]any{"name": name, "slug": slug}
			if domain != "" {
				body["domains"] = []string{domain}
			}
			if logoURL != "" {
				body["logo_url"] = logoURL
			}
			return postOrg("/api/orgs", body)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "Display name")
	cmd.Flags().StringVar(&slug, "slug", "", "URL slug")
	cmd.Flags().StringVar(&domain, "domain", "", "Email domain for autolookup")
	cmd.Flags().StringVar(&logoURL, "logo-url", "", "Absolute http or https logo")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("slug")
	return cmd
}

func orgDomainCmd() *cobra.Command {
	var orgID, domain string
	cmd := &cobra.Command{
		Use:   "domain",
		Short: "Add an email domain to an organization",
		RunE: func(cmd *cobra.Command, args []string) error {
			return postOrg("/api/orgs/"+orgID+"/domains", map[string]string{"domain": domain})
		},
	}
	cmd.Flags().StringVar(&orgID, "org", "", "Organization id or slug")
	cmd.Flags().StringVar(&domain, "domain", "", "Bare email domain")
	_ = cmd.MarkFlagRequired("org")
	_ = cmd.MarkFlagRequired("domain")
	return cmd
}

func orgMemberCmd() *cobra.Command {
	var orgID, userID, role string
	cmd := &cobra.Command{
		Use:   "member",
		Short: "Add a user to an organization",
		RunE: func(cmd *cobra.Command, args []string) error {
			return postOrg("/api/orgs/"+orgID+"/members", map[string]string{"user_id": userID, "role": role})
		},
	}
	cmd.Flags().StringVar(&orgID, "org", "", "Organization id or slug")
	cmd.Flags().StringVar(&userID, "user-id", "", "User id")
	cmd.Flags().StringVar(&role, "role", "member", "member or admin")
	_ = cmd.MarkFlagRequired("org")
	_ = cmd.MarkFlagRequired("user-id")
	return cmd
}

func orgDeleteCmd() *cobra.Command {
	var orgID string
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete an organization",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiDelete(serverURL+"/api/orgs/"+orgID, "", nil)
			return finishOrg(resp, err, "Organization deleted")
		},
	}
	cmd.Flags().StringVar(&orgID, "org", "", "Organization id or slug")
	_ = cmd.MarkFlagRequired("org")
	return cmd
}

func orgRemoveMemberCmd() *cobra.Command {
	var orgID, userID string
	cmd := &cobra.Command{
		Use:   "remove-member",
		Short: "Remove a user from an organization",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiDelete(serverURL+"/api/orgs/"+orgID+"/members/"+userID, "", nil)
			return finishOrg(resp, err, "Member removed")
		},
	}
	cmd.Flags().StringVar(&orgID, "org", "", "Organization id or slug")
	cmd.Flags().StringVar(&userID, "user-id", "", "User id")
	_ = cmd.MarkFlagRequired("org")
	_ = cmd.MarkFlagRequired("user-id")
	return cmd
}

func orgMemberRoleCmd() *cobra.Command {
	var orgID, userID, role string
	cmd := &cobra.Command{
		Use:   "member-role",
		Short: "Set an organization member's role",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := json.Marshal(map[string]string{"role": role})
			if err != nil {
				return err
			}
			resp, err := apiPatch(serverURL+"/api/orgs/"+orgID+"/members/"+userID, "application/json", bytes.NewReader(raw))
			return finishOrg(resp, err, "")
		},
	}
	cmd.Flags().StringVar(&orgID, "org", "", "Organization id or slug")
	cmd.Flags().StringVar(&userID, "user-id", "", "User id")
	cmd.Flags().StringVar(&role, "role", "", "admin or member")
	_ = cmd.MarkFlagRequired("org")
	_ = cmd.MarkFlagRequired("user-id")
	_ = cmd.MarkFlagRequired("role")
	return cmd
}

func finishOrg(resp *http.Response, err error, note string) error {
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("org request failed: %s", bytes.TrimSpace(body))
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if note != "" {
			fmt.Println(note)
		}
		return nil
	}
	fmt.Println(string(body))
	return nil
}

func postOrg(path string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := apiPost(serverURL+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("org request failed: %s", bytes.TrimSpace(body))
	}
	fmt.Println(string(body))
	return nil
}
