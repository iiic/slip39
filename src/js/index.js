(function() {

    // should be 16 but some issues with 16 shares, giving
    // Error: Invalid digest of the shared secret.
    let MAX_SHARES = 16;
    // x of the digest and of the encrypted master secret, shares have 0 to 15
    let DIGEST_X = 254;
    let SECRET_X = 255;
    // y of the lower edge of the graphs, names are under it
    let GRAPH_BOTTOM = 200;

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
    DOM.iterationExponent = $("#iteration-exponent");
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
    DOM.randomSection = $("#random-section");
    DOM.randomValues = $("#random-values");
    DOM.randomRow = $("#random-row");
    DOM.words = $("#words");
    DOM.graph = $("#graph");
    DOM.graphContent = $("#graph-content");
    DOM.existingWordsSection = $("#existing-words-section");
    DOM.existingWords = $("#existing-words");
    DOM.tip = $("#tip");
    DOM.passphraseError = $("#passphrase-error");
    DOM.decrypterError = $("#decrypter-error");

    // Random values used to split the secret, each has its own row in the form.
    // A row is needed when the threshold is at least minThreshold, its value
    // has getLength(length of the master secret) bytes.
    let randomRows = [
        {
            id: "identifier",
            label: "Identifier",
            help: "0000 to 7fff. Marks the shares which belong together. With the two settings above it sets their first two words.",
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

    // New shares in the pictures, the next ones are compared with them.
    let lastShares = [];
    // What the graph shows: the index of the byte and which shares are known.
    let graphByte = 0;
    let graphKnown = [];
    let graphWidth = 0;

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
    DOM.iterationExponent.on("change", updateShares);
    DOM.generate.on("click", generateClicked);
    DOM.newRandom.on("click", updateShares);
    DOM.existingShares.on("input", reconstruct);
    DOM.decrypter.on("input", reconstruct);
    DOM.existingWordsSection.on("toggle", function() {
        clearPicture(DOM.existingWords, DOM.existingShares);
        showExistingWords(readExistingShares());
    });
    DOM.words.add(DOM.existingWords).on("pointerenter", "li", showWordTip).on("pointerleave", "li", hideTip);
    // the width changes with the window and when the section is opened
    new ResizeObserver(function() {
        if (DOM.graph.width() != graphWidth && !DOM.graph.is(":empty")) {
            drawGraph(lastShares);
        }
    }).observe(DOM.graph[0]);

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
                // the error must not stay hidden in the closed section
                DOM.randomSection.prop("open", true);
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

    // Shows an error if SLIP39 does not allow the passphrase. It has the code of
    // the wrong char too, because some chars look like an ordinary space.
    function checkPassphrase(input, error) {
        let passphrase = input.val();
        let wrongChar = passphrase.search(/[^\x20-\x7e]/);
        if (wrongChar != -1) {
            let code = passphrase.codePointAt(wrongChar);
            error.text("Passphrase must contain only ASCII chars (letters without accents, digits, spaces, symbols), but char " + (wrongChar + 1) + " is '" + String.fromCodePoint(code) + "' (U+" + code.toString(16).toUpperCase().padStart(4, "0") + ")");
        }
        error.toggleClass("hidden", wrongChar == -1);
        return wrongChar == -1;
    }

    // Splits the secret using the random values which are in the form.
    function createShares() {
        clearShares();
        let isPassphraseValid = checkPassphrase(DOM.passphrase, DOM.passphraseError);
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
        if (!randomValues || !isPassphraseValid) {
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
            iterationExponent: DOM.iterationExponent.prop("checked") ? 1 : 0,
            identifier: randomValues[0],
            randomPart: randomValues[1],
            randomShares: randomValues.slice(2),
        });
        // show in the UI
        let mnemonics = groups.map(function(group, i) {
            return slip.fromPath("r/" + i).mnemonics[0];
        });
        DOM.newShares.val(mnemonics.join("\n\n"));
        showPictures(mnemonics);
    }

    // Shows pictures of the new shares. All data in them is read from the words.
    function showPictures(mnemonics) {
        let shares = mnemonics.map(readShare);
        showNewWords(shares);
        showGraph(shares);
        lastShares = shares;
    }

    // Removes a picture. Its space stays while there is something in the input,
    // the page must not jump while a value is being typed.
    function clearPicture(picture, input) {
        hideTip();
        picture.css("min-height", input.val().trim() ? picture.height() : "").empty();
    }

    // Reads the words of a share, throws an error if they are wrong.
    function readShare(mnemonic) {
        let share = slip39libs.slip39Helper.decodeMnemonic(mnemonic);
        share.words = mnemonic.toLowerCase().trim().split(/\s+/);
        share.bits = share.words.map(function(word) {
            return getWordNumber(word).toString(2).padStart(10, "0");
        }).join("");
        return share;
    }

    function getWordNumber(word) {
        return slip39libs.slip39Helper.WORD_LIST.indexOf(word);
    }

    // Shows the words of the new shares, the ones changed by the last edit are
    // highlighted.
    function showNewWords(shares) {
        let changedWords = shares[0].words.map(function(word, j) {
            return j + 1;
        }).filter(function(number) {
            return shares.some(function(share, i) {
                return i < lastShares.length && share.words[number - 1] != lastShares[i].words[number - 1];
            });
        });
        let note = "The words changed by the next edit will be highlighted.";
        if (changedWords.length) {
            note = "The last edit changed the highlighted words: " + formatNumbers(changedWords) + ".";
        }
        else if (lastShares.length) {
            note = "The last edit did not change any word.";
        }
        note += " Edits generate new random values too, check 'Keep' at them to see the effect of a single setting.";
        addWords(DOM.words, shares, lastShares, note);
        DOM.words.css("min-height", "");
    }

    // Shows the words of existing shares. Shares of different backups are
    // described apart. Drawing many shares after every typed char is slow, so a
    // closed section stays empty and the words are drawn when it is opened.
    function showExistingWords(mnemonics) {
        if (!DOM.existingWordsSection.prop("open")) {
            DOM.existingWords.css("min-height", "");
            return;
        }
        let backups = new Map();
        let errors = [];
        mnemonics.forEach(function(mnemonic) {
            try {
                let share = readShare(mnemonic);
                // this is the same in all shares of a backup
                let key = [
                    share.identifier,
                    share.extendableBackupFlag,
                    share.iterationExponent,
                    share.groupThreshold,
                    share.groupCount,
                    share.words.length,
                ].join();
                backups.set(key, (backups.get(key) || []).concat(share));
            }
            catch (e) {
                errors.push(mnemonic.substring(0, 30) + "... " + e.message);
            }
        });
        // without any valid share the error at the words is enough
        if (!backups.size) {
            return;
        }
        if (backups.size > 1) {
            errors.push("These shares come from " + backups.size + " different backups, they cannot be combined.");
        }
        errors.forEach(function(error) {
            DOM.existingWords.append($("<p class='text-danger'>").text(error));
        });
        backups.forEach(function(shares) {
            addWords(DOM.existingWords, shares, []);
        });
        DOM.existingWords.css("min-height", "");
    }

    // Adds the words of shares of one backup and the meaning of their bits. The
    // bits which differ from the old shares are highlighted.
    function addWords(parent, shares, oldShares, note) {
        let parts = getParts(shares);

        function isChanged(i, start, length) {
            return i < oldShares.length
                && shares[i].bits.substr(start, length) != oldShares[i].bits.substr(start, length);
        }

        let table = $("<table class='table table-condensed'><thead><tr><th>Part</th><th>Words</th><th>Meaning</th></tr></thead><tbody></tbody></table>");
        parts.forEach(function(part) {
            // the padding is described with the share value
            if (!part.text) {
                return;
            }
            let first = Math.floor(part.start / 10) + 1;
            let last = Math.ceil((part.start + part.length) / 10);
            let row = $("<tr>").toggleClass("changed", shares.some(function(share, i) {
                return isChanged(i, part.start, part.length);
            }));
            row.append($("<td>").append($("<span>").addClass("swatch " + part.style), part.name));
            row.append($("<td>").text(first == last ? first : first + "-" + last));
            row.append($("<td>").append($("<strong>").text(part.value), " ", part.text));
            table.append(row);
        });
        parent.append(table);
        if (note) {
            parent.append($("<p class='help-block'>").text(note));
        }
        shares.forEach(function(share, i) {
            // the tip needs to know what the words belong to
            let list = $("<ol class='words'>").data({ share: share, parts: parts });
            share.words.forEach(function(word, j) {
                let item = $("<li>").text(word).toggleClass("changed", isChanged(i, j * 10, 10));
                addBits(item[0], share, parts, j);
                list.append(item);
            });
            let value = $("<span class='share-value'>").text("value " + bytesToHex(share.share));
            parent.append($("<h4>").append(getShareName(share, hasMembers(shares)) + " ", value), list);
        });
    }

    // Says if there are groups with more shares. This page makes a group for
    // every share. Trezor makes one group with all shares, or more groups in its
    // advanced backup.
    function hasMembers(shares) {
        return shares.some(function(share) {
            return share.memberThreshold > 1 || share.memberIndex > 0;
        });
    }

    function getShareName(share, isMember) {
        if (!isMember) {
            return "Share " + (share.groupIndex + 1);
        }
        if (share.groupCount == 1) {
            return "Share " + (share.memberIndex + 1);
        }
        return "Group " + (share.groupIndex + 1) + " (needs " + share.memberThreshold + "), Share " + (share.memberIndex + 1);
    }

    // Returns the parts of shares of one backup in the order of their bits.
    function getParts(shares) {
        let share = shares[0];
        let isExtendable = share.extendableBackupFlag == 1;
        let valueLength = share.share.length * 8;
        let paddingLength = share.bits.length - 70 - valueLength;
        let threshold = Math.max.apply(null, shares.map(function(share) {
            return Math.max(share.groupThreshold, share.memberThreshold);
        }));
        let inputs = ["master secret", "passphrase", "iteration exponent"]
            .concat(isExtendable ? [] : "identifier")
            .concat(threshold > 1 ? "digest key" : [])
            .concat(threshold > 2 ? "random shares" : []);
        let counts = share.groupThreshold + " of " + share.groupCount;
        let countsText = "The needed and the total number of shares (or their groups), and which of them this one is.";
        if (hasMembers(shares)) {
            if (share.groupCount == 1) {
                counts = share.memberThreshold + " needed";
                countsText = "The number of needed shares, and which of them this one is. The words do not say how many there are.";
            }
            else {
                counts += " groups";
                countsText = "The needed and the total number of groups, how many shares each group needs, and which of them this one is.";
            }
        }
        let parts = [
            {
                name: "Identifier",
                style: "bits-identifier",
                length: 15,
                value: bytesToHex([share.identifier >> 8, share.identifier & 0xff]),
                text: "Random, marks the shares which belong together.",
            },
            {
                name: "Extendable",
                style: "bits-extendable",
                length: 1,
                value: share.extendableBackupFlag,
                text: isExtendable
                    ? "The master secret is encrypted without the identifier."
                    : "The master secret is encrypted with the identifier too.",
            },
            {
                name: "Iteration Exponent",
                style: "bits-exponent",
                length: 4,
                value: share.iterationExponent,
                text: "The encryption takes " + 10000 * Math.pow(2, share.iterationExponent) + " iterations of PBKDF2.",
            },
            {
                name: "Position and Counts",
                style: "bits-position",
                length: 20,
                value: counts,
                text: countsText,
            },
            {
                name: "Padding",
                style: "bits-padding",
                length: paddingLength,
            },
            {
                name: "Share Value",
                style: "bits-value",
                length: valueLength,
                value: valueLength + " bits",
                text: (threshold > 1
                    ? "One point of a curve for each byte, see Graph of the Shares. "
                    : "The encrypted master secret itself. ")
                    + "Depends on the " + inputs.slice(0, -1).join(", ") + " and " + inputs[inputs.length - 1] + "."
                    + (paddingLength ? " Gray bits are padding." : ""),
            },
            {
                name: "Checksum",
                style: "bits-checksum",
                length: 30,
                value: "30 bits",
                text: "Detects typos. Calculated from all the words before it.",
            },
        ];
        let start = 0;
        parts.forEach(function(part) {
            part.start = start;
            start += part.length;
        });
        return parts;
    }

    // Returns the parts which have some bits in a word, with these bits.
    function getWordParts(share, parts, wordIndex) {
        let start = wordIndex * 10;
        return parts.map(function(part) {
            let from = Math.max(start, part.start);
            let to = Math.min(start + 10, part.start + part.length);
            return { part: part, offset: from - start, bits: share.bits.substring(from, Math.max(from, to)) };
        }).filter(function(wordPart) {
            return wordPart.bits;
        });
    }

    // Draws the bits of a word, 1 is a tall bar and 0 a short one.
    function addBits(parent, share, parts, wordIndex) {
        let svg = addSvg(parent, "svg", { width: 68, height: 10, "aria-hidden": true });
        getWordParts(share, parts, wordIndex).forEach(function(wordPart) {
            let path = "";
            for (let i=0; i<wordPart.bits.length; i++) {
                let height = wordPart.bits[i] == "1" ? 10 : 3;
                path += "M" + (wordPart.offset + i) * 7 + " 10v-" + height + "h5v" + height + "z";
            }
            addSvg(svg, "path", { class: wordPart.part.style, d: path });
        });
    }

    function showWordTip() {
        let item = $(this);
        let list = item.parent();
        let tip = $("<div>").append($("<strong>").text(item.text()), " is " + getWordNumber(item.text()) + " in the word list (0 to 1023)");
        getWordParts(list.data("share"), list.data("parts"), item.index()).forEach(function(wordPart) {
            tip.append($("<div>").append($("<span>").addClass("swatch " + wordPart.part.style), $("<strong>").text(wordPart.bits), " " + wordPart.part.name));
        });
        let box = this.getBoundingClientRect();
        showTip(tip, box.left, box.top, box.bottom);
    }

    // Returns sorted numbers as text, for example "2, 5-20".
    function formatNumbers(numbers) {
        let ranges = [];
        numbers.forEach(function(number) {
            let last = ranges[ranges.length - 1];
            if (last && last[1] == number - 1) {
                last[1] = number;
            }
            else {
                ranges.push([number, number]);
            }
        });
        return ranges.map(function(range) {
            return range[0] == range[1] ? range[0] : range.join("-");
        }).join(", ");
    }

    // Shows the graph and its controls.
    function showGraph(shares) {
        let threshold = shares[0].groupThreshold;
        let length = shares[0].share.length;
        // keep the choices of the user if they still make sense
        if (!lastShares.length || shares.length != lastShares.length || threshold != lastShares[0].groupThreshold) {
            graphKnown = shares.map(function(share, i) {
                return i < threshold;
            });
        }
        if (graphByte >= length) {
            graphByte = 0;
        }
        DOM.graph.html(DOM.graphContent.html()).css("min-height", "");
        $("#graph-length").text(length);
        for (let i=0; i<length; i++) {
            $("#graph-byte").append($("<option>").val(i).text(i + 1));
        }
        $("#graph-byte").val(graphByte).on("change", function() {
            graphByte = parseInt(this.value);
            drawGraph(shares);
        });
        shares.forEach(function(share, i) {
            let box = $("<input type='checkbox' autocomplete='off'>").prop("checked", graphKnown[i]);
            box.on("change", function() {
                graphKnown[i] = this.checked;
                drawGraph(shares);
            });
            $("#graph-shares").append($("<label class='checkbox-inline'>").append(box, " Share " + (i + 1) + ": ", $("<span>")));
        });
        [
            ["known", "share you have"],
            ["unknown", "other share"],
            ["digest", "digest, detects wrong shares"],
            ["secret", "encrypted master secret"],
        ].forEach(function(mark) {
            if (mark[0] == "digest" && threshold == 1) {
                return;
            }
            let item = $("<span>").appendTo("#graph-legend");
            addMark(addSvg(item[0], "svg", { "aria-hidden": true }), mark[0], 8, 8);
            item.append(mark[1]);
        });
        drawGraph(shares);
    }

    // Draws both graphs of the selected byte.
    function drawGraph(shares) {
        // it is zero in a closed section, opening it draws the graph
        graphWidth = DOM.graph.width();
        if (!graphWidth) {
            return;
        }
        let threshold = shares[0].groupThreshold;
        let known = shares.filter(function(share, i) {
            return graphKnown[i];
        }).slice(0, threshold);
        let isFound = known.length == threshold;
        // values of the selected byte, the ones which cannot be known are missing
        let points = new Map(known.map(function(share) {
            return [share.groupIndex, [share.share[graphByte]]];
        }));
        let values = [];
        for (let x=0; x<=SECRET_X; x++) {
            if (isFound || points.has(x)) {
                values[x] = getPoint(points, x)[0];
            }
        }
        $("#graph-shares span").text(function(i) {
            return values[i] === undefined ? "?" : bytesToHex([values[i]]);
        });
        describeGraph(shares, known, isFound);
        drawIdea(shares.length, threshold, isFound);
        drawReal(shares.length, threshold, isFound, values);
    }

    // Shows what follows from the known shares.
    function describeGraph(shares, known, isFound) {
        let threshold = shares[0].groupThreshold;
        let curve = ["horizontal line", "straight line", "parabola"][threshold - 1] || "curve of degree " + (threshold - 1);
        let curves = curve.replace(/line|parabola|curve/, "$&s");
        let pointsOfShares = known.length == 1 ? "the point of 1 share" : "the points of " + known.length + " shares";
        let result = $("#graph-result").empty();
        if (isFound) {
            let secret = bytesToHex(getPoint(new Map(known.map(function(share) {
                return [share.groupIndex, share.share];
            })), SECRET_X));
            result.append(
                "Only one " + curve + " goes through " + pointsOfShares + ", so the encrypted master secret is known: ",
                $("<span class='share-value'>").append(
                    secret.substring(0, graphByte * 2),
                    $("<strong>").text(secret.substr(graphByte * 2, 2)),
                    secret.substring(graphByte * 2 + 2)
                ),
                ". " + (shares[0].extendableBackupFlag
                    ? "The random values above do not affect it."
                    : "Of the random values above only the identifier affects it.")
                    + " The passphrase turns it back into the master secret."
            );
        }
        else {
            result.text((known.length ? "Many " + curves + " go through " + pointsOfShares + ", so" : "Without any share,")
                + " byte " + (graphByte + 1) + " of the encrypted master secret can still be any of the 256 values.");
        }
        $("#graph-idea-text").text("Threshold " + threshold + " is a " + curve + ", it takes " + threshold + (threshold == 1 ? " point" : " points") + " to draw it."
            + (isFound ? "" : " These are some of the possible " + curves + ".")
            + " The numbers are made up.");
        $("#graph-real-text").text("Byte " + (graphByte + 1) + " of the shares above. "
            + (!isFound ? "Every value of the secret is still possible, none is more likely."
            : threshold == 1 ? "It is the same in all of them."
            : "The calculation in GF(256) keeps every number between 00 and ff, so the " + curve + " looks scattered. The same number of points is needed to find it."));
    }

    // Returns the values of the curves at x. The library gives a wrong result
    // for x of one of the points.
    function getPoint(points, x) {
        return points.has(x) ? points.get(x) : slip39libs.slip39Helper.interpolate(points, x);
    }

    // Draws a smooth curve through made-up points, or some of the possible ones
    // if there are not enough known shares.
    function drawIdea(total, threshold, isFound) {
        let svg = $("#graph-idea").empty()[0];
        let width = svg.getBoundingClientRect().width;
        let secretX = 0.88;
        let knownX = [];

        // Chebyshev polynomial of the right degree, stays between -1 and 1
        function getValue(x) {
            return threshold == 1 ? 0 : Math.cos((threshold - 1) * Math.acos(x));
        }
        function getShareX(i) {
            return total == 1 ? -0.5 : -0.9 + 1.3 * i / (total - 1);
        }
        function toLeft(x) {
            return 10 + (x + 1) / 2 * (width - 20);
        }
        function toTop(value) {
            return GRAPH_BOTTOM - 10 - (value + 1) / 2 * (GRAPH_BOTTOM - 22);
        }

        addSvg(svg, "path", { class: "graph-axis", d: "M0 " + GRAPH_BOTTOM + "H" + width });
        addShareNames(svg, total, function(i) {
            return toLeft(getShareX(i));
        });
        addSvg(svg, "text", { x: toLeft(secretX), y: GRAPH_BOTTOM + 31 }, "secret");
        for (let i=0; i<total; i++) {
            if (graphKnown[i]) {
                knownX.push(getShareX(i));
            }
        }
        // values where the curves reach the secret
        let ends = isFound ? [getValue(secretX)] : [-1, -0.75, -0.5, -0.25, 0, 0.25, 0.5, 0.75, 1];
        // the inner svg cuts off the curves which are too high or too low
        let area = addSvg(svg, "svg", { width: width, height: GRAPH_BOTTOM });
        ends.forEach(function(end) {
            let path = "";
            for (let i=0; i<=400; i++) {
                let x = i / 200 - 1;
                // zero at the known shares, all the curves go through them
                let shift = knownX.reduce(function(product, shareX) {
                    return product * (x - shareX) / (secretX - shareX);
                }, end - getValue(secretX));
                path += (i ? "L" : "M") + toLeft(x).toFixed(1) + " " + toTop(getValue(x) + shift).toFixed(1);
            }
            addSvg(area, "path", { class: isFound ? "graph-line" : "graph-line graph-line-possible", d: path });
        });
        ends.forEach(function(end) {
            addMark(svg, isFound ? "secret" : "possible", toLeft(secretX), toTop(end));
        });
        for (let i=0; i<total; i++) {
            if (isFound || graphKnown[i]) {
                addMark(svg, graphKnown[i] ? "known" : "unknown", toLeft(getShareX(i)), toTop(getValue(getShareX(i))));
            }
        }
    }

    // Draws the real values of the selected byte.
    function drawReal(total, threshold, isFound, values) {
        let svg = $("#graph-real").empty()[0];
        let width = svg.getBoundingClientRect().width;
        let left = 26;
        let hasDigest = threshold > 1;
        let lastUnused = hasDigest ? DIGEST_X - 1 : DIGEST_X;
        // the shares, the digest and the secret get more space than the points
        // between them, which are not used
        let shareWidth = Math.max(8, Math.min(28, (width - 220) / total));
        let unusedLeft = left + total * shareWidth + 10;
        let unusedRight = width - (hasDigest ? 85 : 60);

        function toLeft(x) {
            if (x < total) {
                return left + (x + 0.5) * shareWidth;
            }
            if (x > lastUnused) {
                return width - 20 - (SECRET_X - x) * 40;
            }
            return unusedLeft + (x - total) / (lastUnused - total) * (unusedRight - unusedLeft);
        }
        function toTop(value) {
            return GRAPH_BOTTOM - value / 255 * (GRAPH_BOTTOM - 12);
        }

        [0x00, 0x40, 0x80, 0xc0, 0xff].forEach(function(value) {
            addSvg(svg, "path", { class: value ? "graph-grid" : "graph-axis", d: "M" + left + " " + toTop(value) + "H" + width });
            addSvg(svg, "text", { x: 12, y: toTop(value) + 4 }, bytesToHex([value]));
        });
        addShareNames(svg, total, toLeft);
        addSvg(svg, "text", { x: (unusedLeft + unusedRight) / 2, y: GRAPH_BOTTOM + 31 }, "not used");
        if (hasDigest) {
            addSvg(svg, "text", { x: toLeft(DIGEST_X), y: GRAPH_BOTTOM + 31 }, "digest");
        }
        addSvg(svg, "text", { x: toLeft(SECRET_X), y: GRAPH_BOTTOM + 31 }, "secret");
        let secretTop = isFound ? toTop(values[SECRET_X]) : toTop(0x80);
        addSvg(svg, "text", { class: "graph-value", x: toLeft(SECRET_X) - 12, y: secretTop + 4 }, isFound ? bytesToHex([values[SECRET_X]]) : "any value");
        if (isFound) {
            let dots = "";
            for (let x=total; x<=lastUnused; x++) {
                dots += "M" + toLeft(x).toFixed(1) + " " + toTop(values[x]).toFixed(1) + "h0";
            }
            addSvg(svg, "path", { class: "graph-dots", d: dots });
            if (hasDigest) {
                addMark(svg, "digest", toLeft(DIGEST_X), toTop(values[DIGEST_X]));
            }
            addMark(svg, "secret", toLeft(SECRET_X), secretTop);
        }
        else {
            addSvg(svg, "path", { class: "graph-possible", d: "M" + toLeft(SECRET_X) + " " + toTop(0) + "V" + toTop(255) });
        }
        for (let x=0; x<total; x++) {
            if (values[x] !== undefined) {
                addMark(svg, graphKnown[x] ? "known" : "unknown", toLeft(x), toTop(values[x]));
            }
        }

        // the tip shows the nearest point
        let hover = addSvg(svg, "circle", { class: "mark mark-hover", r: 8, visibility: "hidden" });
        $(svg).off().on("pointermove", function(e) {
            let box = svg.getBoundingClientRect();
            let nearest = 0;
            for (let x=0; x<=SECRET_X; x++) {
                if (Math.abs(toLeft(x) + box.left - e.clientX) < Math.abs(toLeft(nearest) + box.left - e.clientX)) {
                    nearest = x;
                }
            }
            let value = values[nearest];
            let name = nearest < total ? "Share " + (nearest + 1)
                : nearest <= lastUnused ? "Not used"
                : nearest == SECRET_X ? "Encrypted master secret"
                : graphByte < 4 ? "Digest" : "Digest key";
            let tip = $("<div>").append(
                $("<strong>").text(value !== undefined ? bytesToHex([value]) + " = " + value : nearest == SECRET_X ? "any value" : "not known"),
                $("<div>").text(name + ", x = " + nearest)
            );
            $(hover).attr({ cx: toLeft(nearest), cy: toTop(value || 0), visibility: value === undefined ? "hidden" : "visible" });
            showTip(tip, box.left + toLeft(nearest) + 12, box.top, e.clientY);
        }).on("pointerleave", function() {
            $(hover).attr("visibility", "hidden");
            hideTip();
        });
    }

    // Writes the numbers of the shares under a graph, some are left out if they
    // would overlap.
    function addShareNames(svg, total, toLeft) {
        let step = total > 1 ? Math.ceil(18 / (toLeft(1) - toLeft(0))) : 1;
        for (let i=0; i<total; i+=step) {
            addSvg(svg, "text", { x: toLeft(i), y: GRAPH_BOTTOM + 15 }, i + 1);
        }
        addSvg(svg, "text", { x: (toLeft(0) + toLeft(total - 1)) / 2, y: GRAPH_BOTTOM + 31 }, total > 1 ? "shares" : "share");
    }

    // Draws a point of the graph.
    function addMark(svg, kind, x, y) {
        let path = {
            known: "M-6 0a6 6 0 1 0 12 0a6 6 0 1 0-12 0z",
            unknown: "M-5 0a5 5 0 1 0 10 0a5 5 0 1 0-10 0z",
            possible: "M-4 0a4 4 0 1 0 8 0a4 4 0 1 0-8 0z",
            digest: "M-6-6h12v12h-12z",
            secret: "M0-8l8 8-8 8-8-8z",
        }[kind];
        addSvg(svg, "path", { class: "mark mark-" + kind, d: path, transform: "translate(" + x + " " + y + ")" });
    }

    function addSvg(parent, name, attributes, text) {
        let el = document.createElementNS("http://www.w3.org/2000/svg", name);
        Object.keys(attributes).forEach(function(key) {
            el.setAttribute(key, attributes[key]);
        });
        if (text !== undefined) {
            el.textContent = text;
        }
        return parent.appendChild(el);
    }

    // Shows a tip under something which is between top and bottom, or above it
    // if there is no space under it.
    function showTip(content, left, top, bottom) {
        // in the corner it has its full width
        DOM.tip.empty().append(content).removeClass("hidden").css({ left: 0, top: 0 });
        let height = DOM.tip.outerHeight();
        DOM.tip.css({
            left: Math.max(5, Math.min(left, $(window).width() - DOM.tip.outerWidth() - 5)),
            top: bottom + height + 10 > $(window).height() ? Math.max(5, top - height - 6) : bottom + 6,
        });
    }

    function hideTip() {
        DOM.tip.addClass("hidden");
    }

    // Returns the existing shares from the form, one per line.
    function readExistingShares() {
        return DOM.existingShares.val().split("\n").map(function(m) {
            return m.trim();
        }).filter(function(m) {
            return m.length > 0;
        });
    }

    function reconstruct() {
        clearReconstructed();
        let isPassphraseValid = checkPassphrase(DOM.decrypter, DOM.decrypterError);
        if (DOM.existingShares.val().length == 0) {
            return;
        }
        let mnemonics = readExistingShares();
        let passphrase = DOM.decrypter.val();
        showExistingWords(mnemonics);
        let secretBytes = "";
        try {
            secretBytes = slip39libs.slip39.recoverSecret(mnemonics, passphrase);
        }
        catch (e) {
            // TODO modify error text and make it easier for users
            DOM.reconstructedError.text(e);
            return;
        }
        // the library uses only a part of a wrong char, the result would be wrong
        if (!isPassphraseValid) {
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
        clearPicture(DOM.words, DOM.masterSecretHex);
        clearPicture(DOM.graph, DOM.masterSecretHex);
        DOM.masterSecretError.html("&nbsp;");
        DOM.totalSharesError.addClass("hidden");
        DOM.thresholdError.addClass("hidden");
        randomRows.forEach(function(row) {
            row.error.addClass("hidden");
        });
    }

    function clearReconstructed() {
        clearPicture(DOM.existingWords, DOM.existingShares);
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
