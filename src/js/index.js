(function() {

    // should be 16 but some issues with 16 shares, giving
    // Error: Invalid digest of the shared secret.
    let MAX_SHARES = 16;

    let DOM = {};
    DOM.baseText = $("#base-text");
    DOM.baseTextError = $("#base-text-error");
    DOM.baseTextHash = $("#base-text-hash");
    DOM.baseTextHashError = $("#base-text-hash-error");
    DOM.baseTextStrength = $("#base-text-strength");
    DOM.masterSecretHex = $("#master-secret-hex");
    DOM.passphrase = $("#passphrase");
    DOM.totalShares = $("#total-shares");
    DOM.threshold = $("#threshold");
    DOM.extendable = $("#extendable");
    DOM.newShares = $("#new-shares");
    DOM.generate = $(".generate");
    DOM.masterSecretError = $("#master-secret-error");
    DOM.totalSharesError = $("#total-shares-error");
    DOM.thresholdError = $("#threshold-error");
    DOM.existingShares = $("#existing-shares");
    DOM.decrypter = $("#decrypter");
    DOM.reconstructedHex = $("#reconstructed-hex");
    DOM.reconstructedError = $("#reconstructed-error");
    DOM.newRandom = $("#new-random");
    DOM.randomValues = $("#random-values");
    DOM.randomRow = $("#random-row");

    // Random values used to split the secret, each has its own row in the form.
    // A row is needed when the threshold is at least minThreshold, its value
    // has getLength(length of the master secret) bytes.
    let randomRows = [
        {
            id: "identifier",
            label: "Identifier",
            help: "0000 to 7fff. Marks the shares which belong together and sets their first two words.",
            minThreshold: 1,
            maxFirstByte: 0x7f, // it has only 15 bits
            getLength: function() { return 2; },
        },
        {
            id: "digest-key",
            label: "Digest Key",
            help: "Key of the digest which detects wrong shares. Keep it and any random shares below as secret as the master secret, whoever knows them needs only one more share to recover it.",
            minThreshold: 2,
            maxFirstByte: 0xff,
            getLength: function(secretLength) { return secretLength - 4; },
        },
    ];
    for (let i=1; i<=MAX_SHARES-2; i++) {
        randomRows.push({
            id: "random-share-" + i,
            label: "Random Share " + i,
            help: "Becomes the value of share " + i + ".",
            minThreshold: i + 2,
            maxFirstByte: 0xff,
            getLength: function(secretLength) { return secretLength; },
        });
    }
    randomRows.forEach(addRandomRow);
    generateRandomValues();

    DOM.baseText.on("input", updateMasterSecret);
    DOM.baseTextStrength.on("change", function() {
        if (DOM.baseText.val()) {
            updateMasterSecret();
        }
    });
    DOM.masterSecretHex.on("input", updateShares);
    DOM.passphrase.on("input", updateShares);
    DOM.totalShares.on("input", updateShares);
    DOM.threshold.on("input", updateShares);
    DOM.extendable.on("change", updateShares);
    DOM.generate.on("click", generateClicked);
    DOM.newRandom.on("click", updateShares);
    DOM.existingShares.on("input", reconstruct);
    DOM.decrypter.on("input", reconstruct);

    // do not scroll past the base text above
    DOM.masterSecretHex[0].focus({ preventScroll: true });

    function generateClicked(e) {
        // get strength value
        let strengthStr = e.target.getAttribute("data-strength");
        let strength = parseInt(strengthStr);
        // validate strength value
        if (isNaN(strength)) {
            // TODO
        }
        if (strength % 16 != 0) {
            // TODO
        }
        // generate master secret from a random base text
        DOM.baseText.val(generateBaseText(strength));
        DOM.baseTextStrength.val(strength);
        updateMasterSecret();
    }

    // Calculates the master secret from the base text.
    function updateMasterSecret() {
        let text = DOM.baseText.val();
        // everybody knows the hash of an empty text, do not use it
        let hash = text ? slip39libs.createHash("sha256").update(text, "utf8").digest("hex") : "";
        DOM.baseTextHash.val(hash);
        DOM.masterSecretHex.val(hash.substring(0, DOM.baseTextStrength.val() / 4));
        updateShares();
    }

    // Shows an error if the base text is certainly too short or if the master
    // secret does not come from it.
    function checkBaseText() {
        let strength = parseInt(DOM.baseTextStrength.val());
        // separators of dice rolls do not make the text harder to guess
        let chars = Array.from(DOM.baseText.val().replace(/[\s,]/g, ""));
        let needed = Math.ceil(strength / Math.log2(countPossibleChars(chars)));
        DOM.baseTextError.text("Too short: " + strength + " bits need at least " + needed + " random characters of this kind. This text has " + chars.length + " without spaces and commas.");
        DOM.baseTextError.toggleClass("hidden", !DOM.baseText.val() || chars.length >= needed);
        let secretFromText = DOM.baseTextHash.val().substring(0, strength / 4);
        DOM.baseTextHashError.toggleClass("hidden", !secretFromText || readMasterSecretHex().toLowerCase() == secretFromText);
    }

    // Guesses from how many different chars the text was made.
    function countPossibleChars(chars) {
        if (new Set(chars).size <= 2) {
            return 2; // coin flips
        }
        let text = chars.join("");
        if (/^[1-6]*$/.test(text)) {
            return 6; // dice rolls
        }
        if (/^[0-9]*$/.test(text)) {
            return 10;
        }
        if (/^[0-9a-f]*$/i.test(text)) {
            return 16;
        }
        return 95; // everything on the keyboard
    }

    function addRandomRow(row) {
        row.el = $(DOM.randomRow.html());
        row.input = row.el.find("input[type=text]");
        row.keep = row.el.find("input[type=checkbox]");
        row.error = row.el.find(".text-danger");
        row.input.attr("id", row.id);
        row.el.find(".control-label").attr("for", row.id).text(row.label);
        row.el.find(".help-block").text(row.help);
        // an edited value must not be replaced by a random one
        row.input.on("input", function() {
            row.keep.prop("checked", true);
            createShares();
        });
        DOM.randomValues.append(row.el);
    }

    // Shows the rows needed for the current threshold and puts new random
    // values in them, except for those with 'Keep' checked.
    function generateRandomValues() {
        let threshold = Math.max(1, parseInt(DOM.threshold.val()) || 1);
        let secretLength = hexToBytes(readMasterSecretHex()).length;
        randomRows.forEach(function(row) {
            row.el.toggleClass("hidden", threshold < row.minThreshold);
            if (row.keep.prop("checked")) {
                return;
            }
            let length = Math.max(0, row.getLength(secretLength));
            let bytes = crypto.getRandomValues(new Uint8Array(length));
            bytes[0] &= row.maxFirstByte;
            row.input.val(bytesToHex(bytes));
        });
    }

    // Returns the random values needed for the threshold as arrays of bytes,
    // in the order of randomRows, or null if any of them is not valid.
    function readRandomValues(threshold, secretLength) {
        let valid = true;
        let rows = randomRows.filter(function(row) {
            return threshold >= row.minThreshold;
        });
        let values = rows.map(function(row) {
            let hex = row.input.val().trim();
            let bytes = hexToBytes(hex);
            let hexLength = row.getLength(secretLength) * 2;
            let error = "";
            if (hex.length != hexLength || !/^[0-9a-f]*$/i.test(hex)) {
                error = "Must be " + hexLength + " hex chars";
            }
            else if (bytes[0] > row.maxFirstByte) {
                error = "Must be 7fff or less";
            }
            if (error) {
                row.error.text(error);
                row.error.removeClass("hidden");
                valid = false;
            }
            return bytes;
        });
        return valid ? values : null;
    }

    // Splits the secret using new random values. Using the same ones for
    // different secrets would reveal how the secrets are related.
    function updateShares() {
        checkBaseText();
        generateRandomValues();
        createShares();
    }

    // Returns the Master Secret from the form, spaces around it are ignored.
    function readMasterSecretHex() {
        return DOM.masterSecretHex.val().trim();
    }

    // Splits the secret using the random values which are in the form.
    function createShares() {
        clearShares();
        // parse parameters
        let masterSecretHex = readMasterSecretHex();
        let masterSecretBytes = hexToBytes(masterSecretHex);
        let wrongChar = masterSecretHex.search(/[^0-9a-f]/i);
        if (wrongChar != -1) {
            showMasterSecretError("Master Secret must contain only hex chars (0-9, a-f), but char " + (wrongChar + 1) + " is '" + masterSecretHex[wrongChar] + "'");
            return;
        }
        if (masterSecretHex.length < 32) {
            showMasterSecretError("Master Secret must be at least 128 bits (32 hex chars)");
            return;
        }
        // count the chars, hexToBytes hides a missing one by adding a zero
        if (masterSecretHex.length % 4 != 0) {
            showMasterSecretError("Master Secret must be an even number of bytes (multiples of 4 hex chars)");
            return;
        }
        let totalShares = parseInt(DOM.totalShares.val());
        if (isNaN(totalShares)) {
            showTotalSharesError("Value must be a number");
            return;
        }
        if (totalShares <= 0) {
            showTotalSharesError("Must be at least 1");
            return;
        }
        if (totalShares > MAX_SHARES) {
            showTotalSharesError("Total shares must be " + MAX_SHARES + " or less");
            return;
        }
        let threshold = parseInt(DOM.threshold.val());
        if (isNaN(threshold)) {
            showThresholdError("Value must be a number");
            return;
        }
        if (threshold > totalShares) {
            showThresholdError("Must be less than or equal to total shares");
            return;
        }
        if (threshold <= 0) {
            showThresholdError("Must be greater than 1");
            return;
        }
        let randomValues = readRandomValues(threshold, masterSecretBytes.length);
        if (!randomValues) {
            return;
        }
        let groups = [];
        // for now only one group.
        // in the future this can be more complex.
        // Using 1-of-1 member shares because of this error in slip39 lib:
        // Creating multiple member shares with member threshold 1 is not
        // allowed. Use 1-of-1 member sharing instead.
        for (let i=0; i<totalShares; i++) {
            groups.push([1,1]);
        }
        // create shares
        let slip = slip39libs.slip39.fromArray(
            masterSecretBytes, {
            passphrase: DOM.passphrase.val(),
            threshold: threshold,
            groups: groups,
            extendableBackupFlag: DOM.extendable.prop("checked") ? 1 : 0,
            identifier: randomValues[0],
            randomPart: randomValues[1],
            randomShares: randomValues.slice(2),
        });
        // show in the UI
        let sharesStr = "";
        for (let i=0; i<totalShares; i++) {
            let derivationPath = "r/" + i;
            sharesStr += slip.fromPath(derivationPath).mnemonics + "\n\n";
        }
        DOM.newShares.val(sharesStr.trim());
    }

    function reconstruct() {
        clearReconstructed();
        let mnemonicsStr = DOM.existingShares.val();
        if (mnemonicsStr.length == 0) {
            return;
        }
        let mnemonics = mnemonicsStr.split("\n");
        let passphrase = DOM.decrypter.val();
        mnemonics = mnemonics.map(function(m) {
            return m.trim();
        });
        mnemonics = mnemonics.filter(function(m) {
            return m.length > 0;
        });
        let secretBytes = "";
        try {
            secretBytes = slip39libs.slip39.recoverSecret(mnemonics, passphrase);
        }
        catch (e) {
            // TODO modify error text and make it easier for users
            DOM.reconstructedError.text(e);
            return;
        }
        let secretHex = bytesToHex(secretBytes);
        DOM.reconstructedHex.val(secretHex);
    }

    // Returns a random text with twice as many random bits as the master secret
    // needs, so that none of its strength is lost by hashing.
    function generateBaseText(strengthBits) {
        // TODO test crypto.getRandomValues exists
        // generate secure entropy for the secret
        let buffer = new Uint8Array(strengthBits / 8 * 2);
        return bytesToHex(crypto.getRandomValues(buffer));
    }

    function showMasterSecretError(msg) {
        DOM.masterSecretError.text(msg);
        DOM.masterSecretError.removeClass("hidden");
    }

    function showTotalSharesError(msg) {
        DOM.totalSharesError.text(msg);
        DOM.totalSharesError.removeClass("hidden");
    }

    function showThresholdError(msg) {
        DOM.thresholdError.text(msg);
        DOM.thresholdError.removeClass("hidden");
    }

    function clearShares() {
        DOM.newShares.val("");
        DOM.masterSecretError.html("&nbsp;");
        DOM.totalSharesError.addClass("hidden");
        DOM.thresholdError.addClass("hidden");
        randomRows.forEach(function(row) {
            row.error.addClass("hidden");
        });
    }

    function clearReconstructed() {
        DOM.reconstructedHex.val("");
        DOM.reconstructedError.html("&nbsp;");
    }

    function bytesToHex(u8) {
        let h = "";
        for (i=0; i<u8.length; i++) {
            hexChars = u8[i].toString(16);
            while (hexChars.length % 2 != 0) {
                hexChars = "0" + hexChars;
            }
            h += hexChars;
        }
        return h;
    }

    function hexToBytes(h) {
        // Is left padding suitable here?
        if (h.length % 2 != 0) {
            h = "0" + h;
        }
        // create bytes
        let a = [];
        for (i=0; i<h.length; i+=2) {
            let b = parseInt(h.substring(i, i+2), 16)
            a.push(b);
        }
        return a;
    }

})();
