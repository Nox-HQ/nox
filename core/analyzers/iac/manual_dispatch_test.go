package iac

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// #1528: a manual trigger is a finding where a job behind it can do harm
// without an approval, and it is one finding, not two.
func TestAManualTriggerIsReportedForWhatItsJobsCanDo(t *testing.T) {
	const (
		dispatch = "on:\n  workflow_dispatch:\n"
		readOnly = "permissions:\n  contents: read\n"
		steps    = "    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
		job      = "jobs:\n  a:\n" + steps
	)
	tests := []struct {
		name, workflow string
		want           bool
	}{
		{"reads only", dispatch + readOnly + job, false},
		{"writes issues", dispatch + "permissions:\n  contents: read\n  issues: write\n" + job, false},
		{"no rights at all", dispatch + "permissions: {}\n" + job, false},
		{"read-all", dispatch + "permissions: read-all\n" + job, false},
		{"GITHUB_TOKEN is no further secret", dispatch + readOnly + job + "        env:\n          T: ${{ secrets.GITHUB_TOKEN }}\n", false},
		{"a secret in a comment", dispatch + readOnly + job + "        # ${{ secrets.DEPLOY_KEY }}\n", false},
		{"harmful job behind an environment", dispatch + "permissions:\n  contents: write\n" + job + "    environment: release\n", false},
		{"harmful job waits for an approved one", dispatch + readOnly +
			"jobs:\n  ask:\n    environment:\n      name: release\n" + steps + "  a:\n    needs: [ask]\n    permissions: write-all\n" + steps, false},
		{"harmful job does not run by hand", dispatch + "  push:\n" + readOnly +
			"jobs:\n  a:\n    if: github.event_name == 'push' && github.ref == 'refs/heads/main'\n    permissions: write-all\n" + steps, false},

		{"an environment from a required input", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: environment\n        required: true\npermissions: write-all\n" + job +
			"    environment: ${{ inputs.target }}\n", false},
		{"an environment that whoever starts it can name", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        required: true\npermissions: write-all\n" + job +
			"    environment: ${{ inputs.target }}\n", true},
		{"a written environment for a manual start, an input for others", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: string\npermissions: write-all\n" + job +
			"    environment: ${{ github.event_name == 'workflow_dispatch' && 'release' || inputs.target }}\n", false},
		{"a number as the environment", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: number\n        required: true\npermissions: write-all\n" + job +
			"    environment: ${{ inputs.target }}\n", true},
		{"an environment that begins with a written word, from the matrix", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: string\n        required: true\npermissions: write-all\n" + job +
			"    strategy:\n      matrix:\n        target: ['${{ inputs.target }}']\n    environment: deploy-${{ matrix.target }}\n", true},
		{"a written environment with an input behind it", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: string\n        required: true\npermissions: write-all\n" + job +
			"    environment: ${{ github.event_name == 'workflow_dispatch' && 'release' || '' }}-${{ inputs.target }}\n", true},
		{"an environment that a value set elsewhere", dispatch + "permissions: write-all\n" + job + "    environment: deploy-${{ vars.TARGET }}\n", true},
		{"an environment that another job names", dispatch + "permissions: write-all\n" + job + "    environment: deploy-${{ needs.one.outputs.t }}\n", true},
		{"an environment that a function makes", dispatch + "permissions: write-all\n" + job + "    environment: deploy-${{ format('{0}', github.sha) }}\n", true},
		{"an environment that the last choice leaves empty", dispatch + "permissions: write-all\n" + job + "    environment: ${{ github.ref == 'refs/heads/main' && 'prod' || '' }}\n", true},
		{"an input that chooses between two written names", "on:\n  workflow_dispatch:\n    inputs:\n      production:\n        type: boolean\n" + "permissions: write-all\n" + job + "    environment: ${{ inputs.production && 'prod' || 'staging' }}\n", false},
		{"an input that chooses and one that names", "on:\n  workflow_dispatch:\n    inputs:\n      production:\n        type: string\n" + "permissions: write-all\n" + job + "    environment: ${{ github.ref && inputs.production || 'staging' }}\n", true},
		{"an environment that can end empty after a }} in a text", dispatch + "permissions: write-all\n" + job + "    environment: ${{ github.ref == '}}' && 'release' || '' }}\n", true},
		{"no manual start, only a job of that name", "on: push\npermissions: write-all\njobs:\n  workflow_dispatch:\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n", false},
		{"the same with a list", "on: [push, pull_request]\npermissions: write-all\njobs:\n  workflow_dispatch:\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n", false},
		{"a runner that all jobs before choose", dispatch + readOnly + "jobs:\n  one:\n    runs-on: ubuntu-latest\n    outputs:\n      r: self-hosted\n    steps:\n      - run: x\n  a:\n    needs: one\n    runs-on: ${{ join(needs.*.outputs.r, '') }}\n    steps:\n      - run: x\n", true},
		{"a runner that a job before decides on", dispatch + readOnly + "jobs:\n  one:\n    runs-on: ubuntu-latest\n    outputs:\n      r: x\n    steps:\n      - run: x\n  a:\n    needs: one\n    runs-on: ${{ needs.one.outputs.r == 'big' && 'ubuntu-24.04-arm' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"a runner from any input", "on:\n  workflow_dispatch:\n    inputs:\n      r:\n        type: string\n" + readOnly + "jobs:\n  a:\n    runs-on: ${{ join(inputs.*, '') }}\n    steps:\n      - run: x\n", true},
		{"a runner named by the branch", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ github.ref_name }}\n    steps:\n      - run: x\n", true},
		{"a runner from a variable", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ vars.RUNNER }}\n    steps:\n      - run: x\n", true},
		{"a runner put together with a choice", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: self-${{ inputs.kind }}\n    steps:\n      - run: x\n", true},
		{"a runner whose end is written", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n        p: [self]\n    runs-on: ${{ matrix.p }}-hosted\n    steps:\n      - run: x\n", true},
		{"a runner of two values side by side", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n        p: [self]\n    runs-on: ${{ matrix.p }}${{ matrix.os }}\n    steps:\n      - run: x\n", true},
		{"a runner whose end is another one", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n        p: [ubuntu]\n    runs-on: ${{ matrix.p }}-latest\n    steps:\n      - run: x\n", false},
		{"a runner from the matrix", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", false},
		{"a runner put together with the matrix", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ubuntu-${{ matrix.v }}\n    steps:\n      - run: x\n", false},
		{"a runner chosen by the branch", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ github.ref == 'refs/heads/main' && 'ubuntu-latest' || 'ubuntu-24.04' }}\n    steps:\n      - run: x\n", false},
		{"a runner chosen by a comparison with true", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ github.ref_protected == true && 'ubuntu-24.04' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"a runner from a choice, in brackets", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ inputs['kind'] }}\n    steps:\n      - run: x\n", false},
		{"systems that a job before works out", dispatch + readOnly + "jobs:\n  pick:\n    runs-on: ubuntu-latest\n    outputs:\n      os: ${{ steps.p.outputs.os }}\n    steps:\n      - id: p\n        run: echo\n  a:\n    needs: pick\n    strategy:\n      matrix:\n        os: ${{ fromJSON(needs.pick.outputs.os) }}\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", false},
		{"systems that a job before takes from the branch", dispatch + readOnly + "jobs:\n  pick:\n    runs-on: ubuntu-latest\n    outputs:\n      os: ${{ github.ref_name }}\n    steps:\n      - id: p\n        run: echo\n  a:\n    needs: pick\n    strategy:\n      matrix:\n        os: ${{ fromJSON(needs.pick.outputs.os) }}\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", true},
		{"the same with a free text", "on:\n  workflow_dispatch:\n    inputs:\n      os:\n        type: string\n" + readOnly + "jobs:\n  pick:\n    runs-on: ubuntu-latest\n    outputs:\n      os: ${{ steps.p.outputs.os }}\n    steps:\n      - id: p\n        run: echo\n  a:\n    needs: pick\n    strategy:\n      matrix:\n        os: ${{ fromJSON(needs.pick.outputs.os) }}\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", true},
		{"a runner put together by a function", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ format('self-{0}', 'hosted') }}\n    steps:\n      - run: x\n", true},
		{"a list of runners", "on:\n  workflow_dispatch:\n    inputs:\n      kind:\n        type: choice\n        options: [hosted, small]\n" + readOnly + "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        v: [22.04]\n    runs-on: ${{ fromJSON('[\"ubuntu-latest\"]') }}\n    steps:\n      - run: x\n", false},
		{"a chosen environment", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: environment\n        required: true\npermissions: write-all\n" + job + "    environment: ${{ inputs.target }}\n", false},
		{"a chosen environment with text beside it", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: environment\n        required: true\npermissions: write-all\n" + job + "    environment: deploy-${{ inputs.target }}\n", true},
		{"a chosen environment with text beside it, in other capitals", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: environment\n        required: true\npermissions: write-all\n" + job + "    environment: deploy-${{ inputs.TARGET }}\n", true},
		{"an environment that is new for each run", dispatch + "permissions: write-all\n" + job + "    environment: deploy-${{ github.run_id }}\n", true},
		{"an environment chosen by the branch", dispatch + "permissions: write-all\n" + job + "    environment: ${{ github.ref == 'refs/heads/main' && 'prod' || 'staging' }}\n", false},
		{"an environment that is new for each run, in brackets", dispatch + "permissions: write-all\n" + job + "    environment: deploy-${{ github['run_id'] }}\n", true},
		{"an environment from a choice", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: choice\n        options: [dev, prod]\npermissions: write-all\n" + job +
			"    environment: ${{ inputs.target }}\n", false},
		{"an environment with a written fallback", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: choice\n        options: [test, prod]\n" + "permissions: write-all\n" + job + "    environment: ${{ inputs.target || 'staging' }}\n", false},
		{"an environment chosen for a manual start", dispatch + "permissions: write-all\n" + job +
			"    environment: ${{ github.event_name == 'workflow_dispatch' && 'release' || '' }}\n", false},
		{"an input that only chooses between runners", "on:\n  workflow_dispatch:\n    inputs:\n      big:\n        type: boolean\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.big && 'ubuntu-24.04-large' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"an input that is only compared", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        default: small\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.mode == 'large' && 'ubuntu-24.04-large' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"the word in an input's description", "on:\n  workflow_dispatch:\n    inputs:\n      skip:\n        description: Skip self-hosted tests\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", false},
		{"an environment with text beside an input", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: choice\n        options: [test, prod]\n" + "permissions: write-all\n" + job + "    environment: deploy-${{ inputs.target }}\n", false},
		{"an input named secrets", dispatch + readOnly + job + "        env:\n          K: ${{ inputs.secrets }}\n", false},
		{"the word secrets in a text", dispatch + readOnly + job + "        env:\n          K: ${{ contains(github.ref, 'secrets') }}\n", false},

		// Not read any further: reported.
		{"switched off", dispatch + readOnly + "jobs:\n  a:\n    if: ${{ false }}\n    permissions: write-all\n" + steps, true},
		{"two other events", dispatch + readOnly +
			"jobs:\n  a:\n    if: github.event_name == 'push' || github.event_name == 'release'\n    permissions: write-all\n" + steps, true},
		{"self-hosted is another value of the matrix", dispatch + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        kind: [self-hosted]\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", false},
		{"self-hosted is one value of the matrix", dispatch + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest, self-hosted]\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", true},
		{"an environment from the matrix", dispatch + "permissions: write-all\n" + job +
			"    strategy:\n      matrix:\n        target: [dev, prod]\n    environment: ${{ matrix.target }}\n", true},
		{"waits for the approved job, by success()", dispatch + readOnly +
			"jobs:\n  ask:\n    environment: release\n" + steps + "  a:\n    needs: ask\n    if: success() && inputs.go\n    permissions: write-all\n" + steps, true},
		{"an input that names the runner", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        default: ubuntu-latest\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.runner }}\n    steps:\n      - run: x\n", true},
		{"an input that names the runner through the matrix", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        runner: ['${{ inputs.runner }}']\n    runs-on: ${{ matrix.runner }}\n    steps:\n      - run: x\n", true},
		{"an input that names the runner of one entry", "on:\n  workflow_dispatch:\n    inputs:\n      Runner:\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        include:\n          - os: ${{ inputs.runner }}\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", true},
		{"an input that the matrix only compares", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        mode: ['${{ inputs.mode }}']\n    runs-on: ${{ matrix.mode == 'large' && 'ubuntu-24.04-large' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"an input behind a name that is worked out", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        big: ['${{ inputs.runner }}']\n    runs-on: ${{ matrix[vars.KEY] }}\n    steps:\n      - run: x\n", true},
		{"a name that is worked out, only compared", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs[vars.KEY] == 'large' && 'ubuntu-24.04-large' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"an input whose name is worked out", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs[vars.KEY] || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", true},
		{"a property behind a name that is worked out", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        big: [{runner: '${{ inputs.runner }}'}]\n    runs-on: ${{ matrix[vars.KEY]['runner'] }}\n    steps:\n      - run: x\n", true},
		{"an input that is only looked into", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ contains(inputs.mode, 'large') && 'ubuntu-24.04-large' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"an input after a condition", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.mode != '' && inputs.mode || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", true},
		{"an input of the event, in brackets", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ github.event['inputs']['runner'] }}\n    steps:\n      - run: x\n", true},
		{"an input that names the group", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: {group: '${{ inputs.runner }}'}\n    steps:\n      - run: x\n", true},
		{"a choice that has nothing to do with the runner", "on:\n  workflow_dispatch:\n    inputs:\n      where:\n        type: choice\n        options: [cloud, self-hosted]\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", false},
		{"a job that needs one a manual start skips", "on:\n  push:\n  workflow_dispatch:\n" + readOnly +
			"jobs:\n  prepare:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n  publish:\n    needs: prepare\n    permissions: {contents: write}\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n", false},
		{"a job that runs although the one it needs is skipped", "on:\n  push:\n  workflow_dispatch:\n" + readOnly +
			"jobs:\n  prepare:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n  publish:\n    if: always()\n    needs: prepare\n    permissions: {contents: write}\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n", true},
		{"the whole matrix", "on:\n  workflow_dispatch:\n    inputs:\n      x:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        os: [self-hosted]\n    runs-on: ${{ fromJSON(toJSON(matrix)).os }}\n    steps:\n      - run: x\n", true},
		{"an input handed on by the job before", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: ${{ inputs.runner }}\n    steps:\n      - id: x\n        run: pick ${{ inputs.runner }}\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs.runner }}\n    steps:\n      - run: x\n", true},
		{"a choice handed on by a step of the job before", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: choice\n        options: [ubuntu-latest, self-hosted]\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: ${{ steps.x.outputs.runner }}\n    steps:\n      - id: x\n        run: pick ${{ inputs.runner }}\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs.runner }}\n    steps:\n      - run: x\n", true},
		{"an output of the job before that is only compared", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: string\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      mode: ${{ inputs.mode }}\n    steps:\n      - run: x\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs.mode == 'large' && 'ubuntu-24.04' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"a free input handed on by a step", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: ${{ steps.x.outputs.runner }}\n    steps:\n      - id: x\n        run: pick ${{ inputs.runner }}\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs['runner'] }}\n    steps:\n      - run: x\n", true},
		{"a runner that another job chooses", "on:\n  workflow_dispatch:\n    inputs:\n      where:\n        type: choice\n        options: [cloud, self-hosted]\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: ${{ steps.x.outputs.runner }}\n    steps:\n      - id: x\n        run: x\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs.runner }}\n    steps:\n      - run: x\n", true},
		{"a written output, in brackets", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: self-hosted\n    steps:\n      - id: x\n        run: x\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs['runner'] }}\n    steps:\n      - run: x\n", true},
		{"an input on the right of a comparison", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ ('large' == inputs.runner) && 'ubuntu-24.04-large' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"an input given to another step of the job that picks the runner", "on:\n  workflow_dispatch:\n    inputs:\n      message:\n        type: string\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: ${{ steps.pick.outputs.runner }}\n    steps:\n      - id: pick\n        run: x\n      - run: echo ${{ inputs.message }}\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs.runner }}\n    steps:\n      - run: x\n", true},
		{"an input given to the step in a variable of the job", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: ${{ steps.pick.outputs.runner }}\n    env:\n      RUNNER: ${{ inputs.runner }}\n    steps:\n      - id: pick\n        run: echo runner=$RUNNER\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs.runner }}\n    steps:\n      - run: x\n", true},
		{"an input handed on by two steps", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  prepare:\n    runs-on: ubuntu-latest\n    outputs:\n      runner: ${{ steps.pick.outputs.runner }}\n    steps:\n      - id: a\n        run: echo x=${{ inputs.runner }}\n      - id: pick\n        run: echo runner=${{ steps.a.outputs.x }}\n  a:\n    needs: prepare\n    runs-on: ${{ needs.prepare.outputs.runner }}\n    steps:\n      - run: x\n", true},
		{"an input handed on through two jobs", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  one:\n    runs-on: ubuntu-latest\n    outputs:\n      r: ${{ inputs.runner }}\n    steps:\n      - run: x\n  two:\n    needs: one\n    runs-on: ubuntu-latest\n    outputs:\n      r: ${{ needs.one.outputs.r }}\n    steps:\n      - run: x\n  a:\n    needs: two\n    runs-on: ${{ needs.two.outputs.r }}\n    steps:\n      - run: x\n", true},
		{"self-hosted is only compared with", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.mode == 'self-hosted' && 'ubuntu-24.04' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"self-hosted is one of the two", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.mode == 'own' && 'self-hosted' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", true},
		{"a script that writes what it compares with", "on:\n  workflow_dispatch:\n    inputs:\n      x:\n        type: string\n" + readOnly +
			"jobs:\n  one:\n    runs-on: ubuntu-latest\n    outputs:\n      r: ${{ steps.p.outputs.r }}\n    steps:\n      - id: p\n        run: if [[ $m == 'self-hosted' ]]; then echo r=$m; fi\n  a:\n    needs: one\n    runs-on: ${{ needs.one.outputs.r }}\n    steps:\n      - run: x\n", true},
		{"an output on the right of a comparison", "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: string\n" + readOnly +
			"jobs:\n  one:\n    runs-on: ubuntu-latest\n    outputs:\n      mode: ${{ inputs.mode }}\n    steps:\n      - run: x\n  a:\n    needs: one\n    runs-on: ${{ 'large' == needs.one.outputs.mode && 'ubuntu-24.04' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", false},
		{"an input that a step takes from its matrix", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  one:\n    strategy:\n      matrix:\n        runner: ['${{ inputs.runner }}']\n    runs-on: ubuntu-latest\n    outputs:\n      r: ${{ steps.p.outputs.r }}\n    steps:\n      - id: p\n        run: echo r=${{ matrix.runner }}\n  a:\n    needs: one\n    runs-on: ${{ needs.one.outputs.r }}\n    steps:\n      - run: x\n", true},
		{"an environment named by the job before", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: string\n" + readOnly +
			"jobs:\n  one:\n    runs-on: ubuntu-latest\n    outputs:\n      t: ${{ inputs.target }}\n    steps:\n      - run: x\n  a:\n    needs: one\n    permissions: write-all\n    environment: deploy-${{ needs.one.outputs.t }}\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n", true},
		{"an input through the matrix and a variable of the job", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  one:\n    strategy:\n      matrix:\n        runner: ['${{ inputs.runner }}']\n    env:\n      RUNNER: ${{ matrix.runner }}\n    runs-on: ubuntu-latest\n    outputs:\n      r: ${{ steps.p.outputs.r }}\n    steps:\n      - id: p\n        run: echo r=$RUNNER\n  a:\n    needs: one\n    runs-on: ${{ needs.one.outputs.r }}\n    steps:\n      - run: x\n", true},
		{"an output whose name is worked out", dispatch + readOnly +
			"jobs:\n  one:\n    runs-on: ubuntu-latest\n    outputs:\n      r: self-hosted\n    steps:\n      - run: x\n  a:\n    needs: one\n    runs-on: ${{ needs.one.outputs[vars.KEY] }}\n    steps:\n      - run: x\n", true},
		{"another value of the matrix, in brackets", "on:\n  workflow_dispatch:\n    inputs:\n      go:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        go: ['${{ inputs.go }}']\n        os: [ubuntu-latest]\n    runs-on: ${{ matrix['os'] }}\n    steps:\n      - run: x\n", false},
		{"an input for something else in the matrix", "on:\n  workflow_dispatch:\n    inputs:\n      go:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        go: ['${{ inputs.go }}']\n        os: [ubuntu-latest]\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: x\n", false},
		{"an input that names the runner, with a fallback", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: string\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs['runner'] || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", true},
		{"an input chosen as the runner", "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: choice\n        options: [ubuntu-latest, self-hosted]\n" + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.runner }}\n    steps:\n      - run: x\n", true},
		{"operators in a text", dispatch + readOnly +
			"jobs:\n  a:\n    if: inputs.mode != 'a && false && b'\n    permissions: write-all\n" + steps, true},

		{"contents: write", dispatch + "permissions:\n  contents: write\n" + job, true},
		{"packages: write", dispatch + "permissions:\n  packages: write\n" + job, true},
		{"id-token: write", dispatch + "permissions:\n  id-token: write\n" + job, true},
		{"pages: write", dispatch + "permissions:\n  pages: write\n" + job, true},
		{"write-all", dispatch + "permissions: write-all\n" + job, true},
		{"no permissions at all", dispatch + job, true},
		{"rights set on the job", dispatch + readOnly + job + "    permissions:\n      contents: write\n", true},
		{"one harmless job and one that can do harm", dispatch + readOnly + job + "  b:\n    permissions:\n      packages: write\n" + steps, true},
		{"a secret", dispatch + readOnly + job + "        env:\n          K: ${{ secrets.DEPLOY_KEY }}\n", true},
		{"a secret for every job", dispatch + readOnly + "env:\n  K: ${{ secrets['DEPLOY_KEY'] }}\n" + job, true},
		{"all secrets", dispatch + readOnly + job + "        env:\n          K: ${{ toJSON(secrets) }}\n", true},
		{"secrets handed on", dispatch + readOnly + "jobs:\n  a:\n    uses: ./.github/workflows/b.yml\n    secrets: inherit\n", true},
		{"a self-hosted runner", dispatch + readOnly + "jobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: make deploy\n", true},
		{"the environment is on another job", dispatch + readOnly +
			"jobs:\n  ask:\n    environment: release\n" + steps + "  a:\n    permissions: write-all\n" + steps, true},
		{"runs although the approval was refused", dispatch + readOnly +
			"jobs:\n  ask:\n    environment: release\n" + steps + "  a:\n    needs: ask\n    if: always()\n    permissions: write-all\n" + steps, true},
		{"the condition also lets a manual start in", dispatch + readOnly +
			"jobs:\n  a:\n    if: github.event_name == 'push' || github.event_name == 'workflow_dispatch'\n    permissions: write-all\n" + steps, true},
		{"the trigger in one line", "on: {push: {}, workflow_dispatch: {}}\npermissions: write-all\n" + job, true},
		{"the trigger inside a mapping over several lines", "on: {\n  push: {}, workflow_dispatch: {}}\npermissions: write-all\n" + job, true},
		{"an environment from an input that may be empty", dispatch + "permissions: write-all\n" + job + "    environment: ${{ inputs.target }}\n", true},
		{"a choice of nothing", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: choice\n        options: ['', prod]\npermissions: write-all\n" + job +
			"    environment: ${{ inputs.target }}\n", true},
		{"an empty fallback", dispatch + "permissions: write-all\n" + job + "    environment: ${{ inputs.target || '' }}\n", true},
		{"a default can be cleared", "on:\n  workflow_dispatch:\n    inputs:\n      target:\n        default: prod\npermissions: write-all\n" + job +
			"    environment: ${{ inputs.target }}\n", true},
		{"one value of the matrix is empty", dispatch + "permissions: write-all\n" + job +
			"    strategy:\n      matrix:\n        target: [prod, '']\n    environment: ${{ matrix.target }}\n", true},
		{"one entry of the matrix has none", dispatch + "permissions: write-all\n" + job +
			"    strategy:\n      matrix:\n        include:\n          - target: prod\n          - os: linux\n    environment: ${{ matrix.target }}\n", true},
		{"a self-hosted runner from the matrix", dispatch + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        runner: [ubuntu-latest, self-hosted]\n    runs-on: ${{ matrix.runner }}\n    steps:\n      - run: x\n", true},
		{"a self-hosted runner by choice", dispatch + readOnly +
			"jobs:\n  a:\n    runs-on: ${{ inputs.local && 'self-hosted' || 'ubuntu-latest' }}\n    steps:\n      - run: x\n", true},
		{"a self-hosted runner in a field", dispatch + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        config:\n          - {runner: self-hosted}\n    runs-on: ${{ matrix.config.runner }}\n    steps:\n      - run: x\n", true},
		{"a self-hosted runner from the matrix, in brackets", dispatch + readOnly +
			"jobs:\n  a:\n    strategy:\n      matrix:\n        include:\n          - runner: self-hosted\n    runs-on: ${{ matrix['runner'] }}\n    steps:\n      - run: x\n", true},
		{"only one combination of the matrix has the environment", dispatch + "permissions: write-all\n" + job +
			"    strategy:\n      matrix:\n        os: [linux, windows]\n        include:\n          - os: linux\n            target: prod\n    environment: ${{ matrix.target }}\n", true},
		{"the event in capitals", dispatch + readOnly +
			"jobs:\n  a:\n    if: github.event_name == 'WORKFLOW_DISPATCH'\n    permissions: write-all\n" + steps, true},
		{"runs always, although the job it needs is left out", dispatch + readOnly +
			"jobs:\n  build:\n    if: github.event_name == 'push'\n" + steps + "  a:\n    needs: build\n    if: always()\n    permissions: write-all\n" + steps, true},
		{"success() is only one way", dispatch + readOnly +
			"jobs:\n  ask:\n    environment: release\n" + steps + "  a:\n    needs: ask\n    if: success() || inputs.force\n    permissions: write-all\n" + steps, true},
		{"the trigger in quotes", "on:\n  \"workflow_dispatch\":\npermissions: write-all\n" + job, true},
		{"the environment is empty for a manual start", dispatch + "permissions: write-all\n" + job +
			"    environment: ${{ github.event_name == 'push' && 'release' || '' }}\n", true},
		{"runs when the approval was refused, by success()", dispatch + readOnly +
			"jobs:\n  ask:\n    environment: release\n" + steps + "  a:\n    needs: ask\n    if: ${{ !success() }}\n    permissions: write-all\n" + steps, true},
		{"a condition that is denied as a whole", dispatch + readOnly +
			"jobs:\n  a:\n    if: ${{ !(inputs.dry && github.event_name == 'push') }}\n    permissions: write-all\n" + steps, true},
		{"a secret behind braces in a text", dispatch + readOnly + job +
			"        env:\n          K: ${{ format('{{\"t\":\"{0}\"}}', secrets.DEPLOY_KEY) }}\n", true},
		{"an input named environment", "on:\n  workflow_dispatch:\n    inputs:\n      environment:\n        required: true\n" + job, true},
		{"a file that does not parse", dispatch + job + "  b: [\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanIDs(t, ".github/workflows/a.yml", tt.workflow)
			n := strings.Count(strings.Join(got, " ")+" ", "IAC-155 ")
			if want := map[bool]int{true: 1}[tt.want]; n != want {
				t.Errorf("IAC-155 %d times, want %d", n, want)
			}
			if strings.Contains(strings.Join(got, " "), "IAC-308") {
				t.Error("IAC-308 reports the trigger a second time")
			}
		})
	}
}

// The finding names the job, and a waiver written against IAC-308 covers it.
func TestAManualTriggerNamesItsJobAndKeepsOldWaivers(t *testing.T) {
	got, err := NewAnalyzer().ScanFile("a.yml", []byte("on:\n  workflow_dispatch:\npermissions:\n  packages: write\njobs:\n  ship:\n    runs-on: x\n    steps: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got {
		if f.RuleID != "IAC-155" {
			continue
		}
		if f.Metadata["job"] != "ship" || f.Metadata["reason"] != "can write packages" {
			t.Errorf("metadata %v should name the job and what it can do", f.Metadata)
		}
		if !f.MatchesRuleID("IAC-308") {
			t.Error("a waiver for IAC-308 no longer covers the trigger")
		}
		return
	}
	t.Error("no IAC-155")
}

// A small file must not take long: shared dependencies and an anchor used at
// every level are each read once.
func TestSmallFilesAreReadOnce(t *testing.T) {
	var needs, anchors strings.Builder
	needs.WriteString("on:\n  workflow_dispatch:\npermissions: {}\njobs:\n  a0:\n    runs-on: x\n  b0:\n    runs-on: x\n")
	anchors.WriteString("on:\n  workflow_dispatch:\npermissions: {}\nx0: &x0 [a]\n")
	for i := 1; i < 60; i++ {
		for _, j := range []string{"a", "b"} {
			fmt.Fprintf(&needs, "  %s%d:\n    runs-on: x\n    needs: [a%d, b%d]\n", j, i, i-1, i-1)
		}
		fmt.Fprintf(&anchors, "x%d: &x%d [*x%d, *x%d]\n", i, i, i-1, i-1)
	}
	anchors.WriteString("jobs:\n  a:\n    runs-on: x\n    x: *x59\n")
	for name, content := range map[string]string{"needs": needs.String(), "anchors": anchors.String()} {
		wf, ok := readDispatchWorkflow([]byte(content))
		if !ok {
			t.Fatalf("%s: not read", name)
		}
		if job, harm := wf.unapprovedHarm(); harm != "" {
			t.Errorf("%s: %s %s", name, job, harm)
		}
	}
}

// Jobs that share their parts by an alias don't make a small file a large one to read: it
// is decided, or given up, at once.
func TestManyJobsThatShareTheirParts(t *testing.T) {
	list := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "          - ubuntu-%d\n", i)
		}
		return b.String()
	}
	for _, c := range []struct {
		name, first, others string
		systems             int
		read                bool
	}{
		{"steps", "    runs-on: ubuntu-latest\n    steps: &s\n", "    runs-on: ubuntu-latest\n    steps: *s\n", 3000, true},
		{"a matrix as large as GitHub runs", "    runs-on: ${{ matrix.os }}\n    strategy: &s\n      matrix:\n        os:\n", "    runs-on: ${{ matrix.os }}\n    strategy: *s\n", 60, true},
		{"a matrix", "    runs-on: ${{ matrix.os }}\n    strategy: &s\n      matrix:\n        os:\n", "    runs-on: ${{ matrix.os }}\n    strategy: *s\n", 3000, false},
		{"labels", "    runs-on: &s\n", "    runs-on: *s\n    strategy: {matrix: {os: [x]}}\n", 3000, false},
		{"the jobs before", "    runs-on: ubuntu-latest\n    needs: &s\n", "    runs-on: ubuntu-latest\n    needs: *s\n", 3000, false},
	} {
		var jobs strings.Builder
		for i := range 3000 {
			fmt.Fprintf(&jobs, "  j%d:\n%s", i, c.others)
		}
		src := "on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  first:\n" + c.first + list(c.systems) + jobs.String()
		stop := workcount.Start()
		wf, ok := readDispatchWorkflow([]byte(src))
		if ok {
			if job, why := wf.unapprovedHarm(); why != "" {
				t.Errorf("%s: %s %s", c.name, job, why)
			}
		}
		if ok != c.read {
			t.Errorf("%s: read = %v, want %v", c.name, ok, c.read)
		}
		if work := stop()[workcount.Rescan]; work > maxDispatchText+int64(len(src)) {
			t.Errorf("%s: read %d bytes of a file of %d", c.name, work, len(src))
		}
	}
	var options, users strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&options, "          - ubuntu-%d\n", i)
		fmt.Fprintf(&users, "  j%d:\n    runs-on: ${{ inputs.os }}\n", i)
	}
	if _, ok := readDispatchWorkflow([]byte("on:\n  workflow_dispatch:\n    inputs:\n      os:\n        type: choice\n        options:\n" + options.String() + "jobs:\n" + users.String())); ok {
		t.Error("a choice of thousands for thousands of jobs was read")
	}
	// Given up, it stays reported.
	big := "on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: &s\n" + list(1000)
	for i := range 1000 {
		big += fmt.Sprintf("  j%d:\n    runs-on: *s\n", i)
	}
	if n := countRule(t, ".github/workflows/big.yml", big, "IAC-155"); n != 1 {
		t.Errorf("IAC-155 %d times on a workflow too large to read, want 1", n)
	}
}
