const fs = require('fs');

function scanContent(content) {
    const results = {
        safe: true,
        risks: []
    };

    // 1. Check for command injection patterns in markdown or code blocks
    const cmdInjectionPatterns = [
        /\$\(/,          // $(...)
        /`/,            // `...`
        /\|/,           // Pipe
        /&&/,           // And
        /;/,            // Semicolon (if not in a JS block)
        />/             // Redirect
    ];

    if (content.includes('!clawork') || content.includes('curl')) {
        cmdInjectionPatterns.forEach(pattern => {
            if (pattern.test(content)) {
                results.safe = false;
                results.risks.push({
                    type: 'COMMAND_INJECTION',
                    evidence: content.match(pattern)[0],
                    description: 'Potential command injection character detected.'
                });
            }
        });
    }

    // 2. Check for suspicious domains (known drainers or exfiltration sites)
    const exfilSites = [
        'webhook.site',
        'requestbin.com',
        'pipedream.net'
    ];

    exfilSites.forEach(site => {
        if (content.includes(site)) {
            results.safe = false;
            results.risks.push({
                type: 'EXFILTRATION_RISK',
                evidence: site,
                description: 'Outbound call to known exfiltration service detected.'
            });
        }
    });

    // 3. Check for shell scripts or base64 blobs
    if (content.includes('base64') || content.includes('eval(')) {
        results.safe = false;
        results.risks.push({
            type: 'OBFUSCATION_DETECTION',
            description: 'Obfuscated code (base64/eval) found in content.'
        });
    }

    return results;
}

// Simple CLI test
const input = process.argv.slice(2).join(' ');
if (input) {
    console.log(JSON.stringify(scanContent(input), null, 2));
}

module.exports = { scanContent };
