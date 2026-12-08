package cmd

import (
	"github.com/spf13/cobra"
	"os"
	"os/exec"
	"path/filepath"
)

var CobraClient = &cobra.Command{
	Use:          "client",
	Short:        "client command",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		startMenu()

		exePath, err := os.Executable()
		if err != nil {
			return err
		}
		exeDir := filepath.Dir(exePath)
		clientBin := filepath.Join(exeDir, "client", "Havoc")

		client := exec.Command(clientBin, args...)
		client.Dir = exeDir
		client.Stdout = os.Stdout
		client.Stderr = os.Stderr

		if err := client.Run(); err != nil {
			return err
		}

		return nil
	},
}
