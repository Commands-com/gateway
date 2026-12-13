package oauth

import (
	"os/exec"
	"strings"
	"testing"
)

// Exercise the rendered login script with a local Firebase stub. The CI job
// provides Node, but the Go-only build does not depend on it.
func TestFirebasePopupIsMemoryOnly(t *testing.T) {
	page := renderFirebaseLogin(authorizeRequest{}, "test", "project", "test")
	if strings.Count(page, " disabled onclick=\"signIn(") != 2 {
		t.Fatal("login buttons must start disabled")
	}
	_, after, found := strings.Cut(page, "<script>")
	script, _, closed := strings.Cut(after, "</script>")
	if !found || !closed {
		t.Fatal("missing login script")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required to execute the Firebase popup checks")
	}
	const test = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
async function check(failure) {
  const calls = [];
  const buttons = [{disabled:true},{disabled:true}];
  const fields = { status:{}, 'id-token-field':{}, 'auth-form':{submit(){ calls.push('submit'); }} };
  const document = { querySelectorAll:()=>buttons, getElementById:id=>fields[id] };
  const actions = {
    async signOut() { calls.push('out'); },
    async setPersistence(mode) { calls.push(mode); if(failure==='persistence') throw Error(); },
    async signInWithPopup() {
      calls.push('popup');
      return {user:{async getIdToken(){ calls.push('id'); if(failure==='id') throw Error(); return 'test'; }}};
    }
  };
  function Provider(){ this.addScope = ()=>{}; }
  const auth = Object.assign(()=>actions, { Auth:{Persistence:{NONE:'none'}}, GoogleAuthProvider:Provider, GithubAuthProvider:Provider });
  const ctx = vm.createContext({firebase:{initializeApp(){},auth},document});
  const init = vm.runInContext(script,ctx);
  await ctx.signIn('google');
  await init;
  assert.deepEqual(calls,['out','none']);
  assert(buttons.every(b=>b.disabled===(failure==='persistence')));
  await ctx.signIn('github');
  if (failure==='persistence') assert.deepEqual(calls,['out','none']);
  else {
    const expected = ['out','none','popup','id','out'];
    if (!failure) expected.push('submit');
    assert.deepEqual(calls, expected);
  }
  assert.equal(fields['id-token-field'].value,failure ? undefined : 'test');
}
(async()=>{ for(const failure of [null,'persistence','id']) await check(failure); })()
  .catch(error=>{console.error(error);process.exitCode=1;});
`
	cmd := exec.Command(node, "--input-type=commonjs", "-e", "const script = require('node:fs').readFileSync(0,'utf8');"+test)
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Firebase popup lifecycle: %v\n%s", err, out)
	}
}
