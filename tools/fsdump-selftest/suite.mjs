// A named case for the FS dump self-test: runs the body, prints one line,
// and counts failures. Nothing here talks to a console.
export function createSuite(title) {
    let failed = 0;
    let passed = 0;
    return {
        async test(name, body) {
            try {
                await body();
                passed++;
                console.log("ok  " + name);
                return true;
            } catch (error) {
                failed++;
                // Enough of the stack to hold a whole assertion diff.
                const text = error && error.stack ? error.stack.split("\n").join("\n     ") : String(error);
                console.log("FAIL " + name + ": " + text);
                return false;
            }
        },
        summary() {
            console.log(title + ": " + passed + " passed, " + failed + " failed\n");
            return failed;
        }
    };
}
