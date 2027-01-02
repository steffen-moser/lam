<?php

use Random\Randomizer;

/*
  This code is part of LDAP Account Manager (http://www.ldap-account-manager.org/)

  This program is free software; you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation; either version 2 of the License, or
  (at your option) any later version.

  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program; if not, write to the Free Software
  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

/**
 * Generates passwords for user accounts. Technical callers keep using generateRandomPassword().
 *
 * Prepare the available choices once. The profile preview and the account
 * editor must count and draw from exactly the same sets, including exclusions.
 * Only the account editor knows the user's name and other LDAP attributes.
 *
 * @package lib
 */
final class UserPasswordGenerator {

	public const array DEFAULTS = [
		'mode' => 'random',
		'alphabet' => 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_',
		'lengthMode' => 'legacy',
		'length' => '',
		'maxTotalLength' => '',
		'list' => 'en',
		'minLength' => '3',
		'maxLength' => '8',
		'count' => '6',
		'case' => 'first',
		'symbols' => '-',
		'digits' => '2',
		'position' => 'end',
		'avoid' => 'false',
	];

	private const string AMBIGUOUS = '0Oo1Il';
	/** @var array<string,string> */
	private array $settings = self::DEFAULTS;
	private Randomizer $random;
	private int $minimum = 0;
	private int $maximum = 0;
	/** @var string[] lowercase, uppercase, digits and symbols in policy order */
	private array $classes = [];
	/** @var int[][] possible combinations of required character counts */
	private array $required = [];
	/** @var string[][] one list of words or three lists of letters for a syllable */
	private array $firstPart = [];
	/** @var string[][] subsequent parts may use a different capitalization */
	private array $otherParts = [];
	private string $digits = '';

	/**
	 * @param array<string,mixed> $settings server profile settings
	 * @param LAMConfig|null $profile profile being edited, defaults to the active profile
	 * @throws LAMException invalid settings
	 */
	public function __construct(array $settings, ?LAMConfig $profile = null) {
		// Omitting the engine selects PHP's Random\Engine\Secure.
		$this->random = new Randomizer();
		foreach ($settings as $key => $value) {
			if (!is_string($value)) {
				throw new LAMException(_('Invalid password generator settings.'));
			}
			$this->settings[$key] = $value;
		}
		$this->validate($profile);
	}

	/**
	 * Returns the installed word list names.
	 *
	 * @return string[] names
	 */
	public static function getWordLists(): array {
		$names = [];
		foreach (glob(__DIR__ . '/passwords/*.txt') ?: [] as $file) {
			$name = basename($file, '.txt');
			if (preg_match('/^[a-zA-Z0-9_-]+$/D', $name) && is_file($file) && !is_link($file) && is_readable($file)) {
				$names[] = $name;
			}
		}
		return $names;
	}

	/**
	 * @throws LAMException invalid settings
	 */
	private function validate(?LAMConfig $profile): void {
		$s = $this->settings;
		if (!in_array($s['avoid'], ['true', 'false'], true)) {
			throw new LAMException(_('Invalid password generator settings.'));
		}
		if ($s['mode'] === 'random') {
			if (!in_array($s['lengthMode'], ['legacy', 'policy', 'fixed', 'range'], true)) {
				throw new LAMException(_('Invalid password generator settings.'));
			}
			$alphabet = $this->filterCharacters($s['alphabet']);
			if ((strlen($alphabet) < 2) || !get_preg($alphabet, 'password') || preg_match('/[^!-~]/', $alphabet)) {
				throw new LAMException(_('Please enter at least two different valid password characters.'));
			}
			$this->settings['alphabet'] = $alphabet;
			if ($s['lengthMode'] !== 'legacy') {
				$this->setLengthRange($profile);
			}
			return;
		}
		if (!in_array($s['mode'], ['words', 'syllables'], true)
			|| !in_array($s['case'], ['lower', 'first', 'all'], true)
			|| !in_array($s['position'], ['start', 'end', 'between', 'suffix'], true)) {
			throw new LAMException(_('Invalid password generator settings.'));
		}
		$this->checkNumber('count', 2, 32);
		$this->checkNumber('digits', 0, 32);
		$this->digits = $this->filterCharacters('0123456789');
		if (!get_preg($s['symbols'], 'password') || preg_match('/[^[:punct:]]/', $s['symbols'])) {
			throw new LAMException(_('Please enter only special characters as separators.'));
		}
		$this->settings['symbols'] = $this->filterCharacters($s['symbols']);
		if ($s['mode'] === 'words') {
			$this->checkNumber('minLength', 1, 64);
			$this->checkNumber('maxLength', (int) $s['minLength'], 64);
		}
		$this->firstPart = $this->partChoices($s['case'] !== 'lower');
		$this->otherParts = ($s['case'] === 'first') ? $this->partChoices(false) : $this->firstPart;
	}

	/**
	 * Apply the same profile overrides as checkPasswordStrength(). When an
	 * administrator edits another profile, its limits take precedence over
	 * the ones in the current session. An empty field inherits the global value.
	 *
	 * @throws LAMException incompatible password policy
	 */
	private function setLengthRange(?LAMConfig $profile): void {
		$profile ??= $_SESSION['config'] ?? null;
		$cfg = $_SESSION['cfgMain'] ?? new LAMCfgMain();
		$override = static fn(?string $value, int $default): int => is_numeric($value) ? (int) $value : $default;
		$mode = $this->settings['lengthMode'];
		$policy = $override($profile?->getPwdPolicyMinLength(), $cfg->passwordMinLength);
		if (($policy < 1) && ($mode !== 'fixed')) {
			throw new LAMException(_('Set a minimum length in the password policy or choose a fixed password length.'));
		}
		$limits = [
			$override($profile?->getpwdPolicyMinLowercase(), $cfg->passwordMinLower),
			$override($profile?->getPwdPolicyMinUppercase(), $cfg->passwordMinUpper),
			$override($profile?->getPwdPolicyMinNumeric(), $cfg->passwordMinNumeric),
			$override($profile?->getPwdPolicyMinSymbolic(), $cfg->passwordMinSymbol)
		];
		$alphabet = $this->settings['alphabet'];
		$this->classes = [
			(string) preg_replace('/[^a-z]/', '', $alphabet),
			(string) preg_replace('/[^A-Z]/', '', $alphabet),
			(string) preg_replace('/[^0-9]/', '', $alphabet),
			(string) preg_replace('/[a-zA-Z0-9]/', '', $alphabet)
		];
		$this->required = $this->getRequiredCounts($limits, $cfg->passwordMinClasses, $cfg->checkedRulesCount);
		// Required characters count towards the total length.
		$this->minimum = max($policy, array_sum($this->required[0]));
		if ($mode === 'fixed') {
			$this->checkNumber('length', 1, 256);
			if ((int) $this->settings['length'] < $this->minimum) {
				throw new LAMException(sprintf(_('The fixed password length must be at least %s.'), $this->minimum));
			}
			$this->minimum = (int) $this->settings['length'];
		}
		$this->maximum = $this->minimum;
		if ($mode === 'range') {
			$this->checkNumber('maxTotalLength', 1, 256);
			$this->maximum = (int) $this->settings['maxTotalLength'];
			if ($this->maximum < $this->minimum) {
				throw new LAMException(sprintf(_('The maximum password length must be at least %s.'), $this->minimum));
			}
		}
	}

	/**
	 * Four rules check the minimum per class. A fifth rule checks how many
	 * different classes are present. LAM can require just a subset of them.
	 *
	 * For example, if the minimum is three digits, a single digit counts
	 * towards the fifth rule. A second digit would satisfy no further rule.
	 * This leaves at most three counts to try per class (zero, one, minimum).
	 * Keep all ties for the shortest allocation. Each remaining position
	 * can then draw from the entire alphabet.
	 *
	 * @param int[] $limits minimum counts for each class
	 * @return int[][] shortest combinations of character counts
	 * @throws LAMException insufficient alphabet
	 */
	private function getRequiredCounts(array $limits, int $minClasses, int $rules): array {
		$combinations = [[]];
		foreach ($limits as $i => $limit) {
			$counts = ($this->classes[$i] === '') ? [0] : array_unique([0, 1, $limit]);
			$next = [];
			foreach ($combinations as $combination) {
				foreach ($counts as $count) {
					$next[] = [...$combination, $count];
				}
			}
			$combinations = $next;
		}
		$requiredRules = ($rules === -1) ? 5 : $rules;
		$byLength = [];
		foreach ($combinations as $counts) {
			$matches = (count(array_filter($counts)) >= $minClasses) ? 1 : 0;
			foreach ($limits as $i => $limit) {
				if ($counts[$i] >= $limit) {
					$matches++;
				}
			}
			if ($matches >= $requiredRules) {
				$byLength[array_sum($counts)][] = $counts;
			}
		}
		if (empty($byLength)) {
			throw new LAMException(_('The allowed characters cannot satisfy the password policy.'));
		}
		return $byLength[min(array_keys($byLength))];
	}

	/**
	 * @throws LAMException invalid number
	 */
	private function checkNumber(string $key, int $min, int $max): void {
		$value = $this->settings[$key];
		if (!ctype_digit($value) || ($value < $min) || ($value > $max)) {
			throw new LAMException(sprintf(_('Please enter a number between %s and %s.'), $min, $max));
		}
	}

	/**
	 * PHP draws positions in the string. With "aab", a would be twice as
	 * likely as b. Keep one copy of each allowed ASCII character.
	 *
	 * @see https://www.php.net/manual/en/random-randomizer.getbytesfromstring.php
	 */
	private function filterCharacters(string $characters): string {
		if ($this->settings['avoid'] === 'true') {
			$characters = str_replace(str_split(self::AMBIGUOUS), '', $characters);
		}
		return count_chars($characters, 3);
	}

	/**
	 * Filter the actual spelling. For example, excluding lowercase l must
	 * still allow a word starting with uppercase L.
	 *
	 * @return string[][] independent choices for one word or syllable
	 */
	private function partChoices(bool $capitalize): array {
		if ($this->settings['mode'] === 'words') {
			return [$this->readWords($capitalize)];
		}
		$onset = 'bcdfghjklmnprstvwz';
		return [
			str_split($this->filterCharacters($capitalize ? strtoupper($onset) : $onset)),
			str_split($this->filterCharacters('aeiou')),
			str_split($this->filterCharacters('bdfgklmnprst'))
		];
	}

	/**
	 * Cache the filtered list for this request. The first word may use a
	 * different spelling and therefore needs its own cache entry.
	 *
	 * @return string[] eligible words
	 * @throws LAMException missing or unusable list
	 */
	private function readWords(bool $capitalize): array {
		static $cache = [];
		$s = $this->settings;
		$name = $s['list'];
		$key = implode(':', [$name, $s['minLength'], $s['maxLength'], $s['avoid'], (int) $capitalize]);
		if (isset($cache[$key])) {
			return $cache[$key];
		}
		if (!in_array($name, self::getWordLists(), true)) {
			throw new LAMException(_('The selected word list is not available.'));
		}
		$lines = file(__DIR__ . '/passwords/' . $name . '.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		if ($lines === false) {
			throw new LAMException(_('Unable to read file.'));
		}
		$words = [];
		foreach ($lines as $line) {
			if (!preg_match('/^[a-zA-Z]+$/D', $line)) {
				throw new LAMException(_('Please use one word per line with letters from A to Z.'));
			}
			$word = strtolower($line);
			if ((strlen($word) < $s['minLength']) || (strlen($word) > $s['maxLength'])) {
				continue;
			}
			if ($capitalize) {
				$word = ucfirst($word);
			}
			if (($s['avoid'] === 'true') && (strpbrk($word, self::AMBIGUOUS) !== false)) {
				continue;
			}
			// "River" and "river" now have the same spelling. Giving them
			// separate entries would make that word more likely than others.
			$words[$word] = true;
		}
		if (count($words) < 2) {
			throw new LAMException(_('Too few words match the password settings.'));
		}
		return $cache[$key] = array_keys($words);
	}

	/**
	 * Draw a word or a consonant-vowel-consonant syllable. Each call draws
	 * independently with replacement, so a word may occur more than once.
	 *
	 * @see https://www.php.net/manual/en/random-randomizer.getint.php
	 */
	private function nextPart(bool $first): string {
		$part = '';
		foreach (($first ? $this->firstPart : $this->otherParts) as $choices) {
			$part .= $choices[$this->random->getInt(0, count($choices) - 1)];
		}
		return $part;
	}

	private function separator(): string {
		$symbols = $this->settings['symbols'];
		return ($symbols === '') ? '' : $this->random->getBytesFromString($symbols, 1);
	}

	/**
	 * Draw the required characters first and shuffle them with the remaining ones.
	 */
	private function randomCharacters(): string {
		$length = $this->random->getInt($this->minimum, $this->maximum);
		$counts = $this->required[$this->random->getInt(0, count($this->required) - 1)];
		$password = '';
		foreach ($counts as $i => $count) {
			if ($count > 0) {
				$password .= $this->random->getBytesFromString($this->classes[$i], $count);
			}
		}
		if (strlen($password) < $length) {
			$password .= $this->random->getBytesFromString($this->settings['alphabet'], $length - strlen($password));
		}
		return $this->random->shuffleBytes($password);
	}

	/**
	 * Describes the effective settings for the server profile preview.
	 */
	public function getDescription(): string {
		if ($this->settings['mode'] === 'words') {
			return sprintf(_('%s words'), $this->settings['count']);
		}
		if ($this->settings['mode'] === 'syllables') {
			return sprintf(_('%s syllables'), $this->settings['count']);
		}
		if ($this->settings['lengthMode'] === 'legacy') {
			return _('Previous LAM calculation');
		}
		if ($this->minimum === $this->maximum) {
			return sprintf(_('Exactly %s characters'), $this->minimum);
		}
		return sprintf(_('%s to %s characters'), $this->minimum, $this->maximum);
	}

	/**
	 * Estimates a lower bound on the min-entropy of the local generator.
	 *
	 * Let p be the probability of its most likely output. Min-entropy is
	 * -log2(p) bits. For example, eight equally likely outputs give three
	 * bits. If the most likely one occurs a quarter of the time, that gives two.
	 *
	 * The estimate describes the distribution of candidates for these settings.
	 * Account-specific and external checks can discard candidates and change
	 * the distribution. They are outside this estimate. Return null if the
	 * calculation does not apply. Zero is a valid bound.
	 *
	 * @see https://doi.org/10.6028/NIST.SP.800-90B Section 2.1, definition of min-entropy
	 *
	 * @return array{bits: ?int, choices: string, warning: string}
	 */
	public function getEntropyEstimate(): array {
		$s = $this->settings;
		if ($s['mode'] === 'random') {
			return $this->estimateRandomCharacters();
		}
		$count = (int) $s['count'];
		$digits = (int) $s['digits'];
		// In suffix mode only the digit block gets a separator. With no
		// digits there is no block. Other modes separate adjacent groups.
		$separators = ($s['position'] === 'suffix') ? (int) ($digits > 0) : $count - 1;
		$symbols = strlen($s['symbols']);
		$warning = '';
		// A word uses one list. A syllable has three independent draws,
		// e.g. 18 initial consonants x 4 vowels x 11 final consonants
		// with capital initials and ambiguous characters excluded.
		$first = array_product(array_map(count(...), $this->firstPart));
		$other = array_product(array_map(count(...), $this->otherParts));
		if ($s['mode'] === 'words') {
			$choices = ($first === $other) ? sprintf(_('%s distinct words after filtering.'), $first)
				: sprintf(_('%s choices for the first word, %s for each other word.'), $first, $other);
			$firstLengths = array_map(strlen(...), $this->firstPart[0]);
			$otherLengths = array_map(strlen(...), $this->otherParts[0]);
			$shortest = min($firstLengths) + ($count - 1) * min($otherLengths);
			$longest = max($firstLengths) + ($count - 1) * max($otherLengths);
			// "aaa" + "aaaa" and "aaaa" + "aaa" can give the same password.
			// Counting both would overstate the number of distinct outputs.
			// Fixed lengths, capital initials or a non-letter at every
			// boundary let us recover the sequence unambiguously.
			$separate = ($s['case'] === 'all') || (($symbols > 0) && ($s['position'] !== 'suffix'))
				|| (($s['position'] === 'between') && ($digits >= $count - 1));
			if (!$separate && ($shortest !== $longest)) {
				$warning = _('Word boundaries may be ambiguous. Separate each pair of words or use a single word length.');
			}
			elseif (!$this->shortestWordsPassPolicy($shortest, $separators)) {
				$warning = _('The policy may exclude some word combinations. Increase the minimum word length or the word count.');
			}
		}
		else {
			$choices = ($first === $other) ? sprintf(_('%s possible syllables after filtering.'), $first)
				: sprintf(_('%s choices for the first syllable, %s for each other syllable.'), $first, $other);
		}
		// Independent choices multiply, so their logarithms add. With F
		// choices for the first word and W for each later one, four words
		// give F * W^3 sequences. Eight choices per digit add three bits each.
		// A fixed separator adds log2(1) = 0. Round only after adding all parts.
		$bits = log($first, 2) + ($count - 1) * log($other, 2) + $digits * log(strlen($this->digits), 2);
		if ($digits > 0) {
			$choices .= ' ' . sprintf(_('%s choices per digit.'), strlen($this->digits));
		}
		if (($symbols > 0) && ($separators > 0)) {
			$bits += $separators * log($symbols, 2);
			$choices .= ' ' . sprintf(_('%s choices per separator.'), $symbols);
		}
		return ['bits' => $warning === '' ? (int) floor($bits) : null, 'choices' => $choices, 'warning' => $warning];
	}

	/**
	 * Test the shortest possible sequence against the local length and
	 * character class rules. Longer words only add lowercase letters.
	 * If even the shortest sequence passes, every sequence passes these
	 * rules. Otherwise some draws may be discarded and we omit the estimate.
	 * The sample represents character counts only and must stay local.
	 */
	private function shortestWordsPassPolicy(int $letters, int $separators): bool {
		if (!isset($_SESSION['cfgMain']) || !empty($_SESSION['cfgMain']->externalPwdCheckUrl)) {
			return false;
		}
		$s = $this->settings;
		$count = (int) $s['count'];
		$upper = match ($s['case']) {
			'all' => $count,
			'first' => 1,
			default => 0
		};
		$sample = str_repeat('A', $upper) . str_repeat('a', $letters - $upper)
			. str_repeat('2', (int) $s['digits']);
		if ($s['symbols'] !== '') {
			$sample .= str_repeat('-', $separators);
		}
		return checkPasswordStrength($sample, [], [])->isValid();
	}

	/**
	 * Consider a fixed length, set of required counts and order of the draws.
	 * Each draw is then independent. A particular password's probability
	 * across all such cases is a weighted average of its probabilities in
	 * each case. It cannot exceed the largest of them.
	 *
	 * We therefore use the smallest bound over all required combinations.
	 * Longer lengths only add unrestricted draws. We give no extra bits for
	 * selecting a length, picking a combination or shuffling the result.
	 *
	 * @return array{bits: ?int, choices: string, warning: string}
	 */
	private function estimateRandomCharacters(): array {
		$alphabet = strlen($this->settings['alphabet']);
		$choices = sprintf(_('%s distinct characters after filtering.'), $alphabet);
		if ($this->settings['lengthMode'] === 'legacy') {
			$lengths = getRandomPasswordLengths(14);
			$pools = getRandomPasswordAlphabets();
			$cfg = $_SESSION['cfgMain'] ?? new LAMCfgMain();
			if (($this->settings['alphabet'] !== count_chars($pools[0], 3))
				|| (count(array_filter(array_slice($lengths, 1))) < $cfg->passwordMinClasses)) {
				return ['bits' => null, 'choices' => $choices,
					'warning' => _('The previous LAM calculation may discard candidates. Choose a different length option for an estimate.')];
			}
			// getRandomNumber() supplies six random bytes. Reducing modulo
			// n gives at most ceil(2^48 / n) inputs for any one character.
			// For the original pools (65, 26, 26, 10, 3) this lets us count
			// 6, 4, 4, 3 and 1 whole bits per draw respectively.
			$bits = 0;
			foreach ($pools as $i => $pool) {
				$bits += $lengths[$i] * floor(log(strlen($pool), 2));
			}
			$choices .= ' ' . _('The previous LAM calculation adds required characters to the random part.');
		}
		else {
			$bits = INF;
			// All shortest combinations reserve the same number of positions.
			// For example, a minimum of 16 with one character from each
			// class leaves 12 free positions. The default pools then give
			// 65^12 * 26 * 26 * 10 * 3 possibilities for a fixed order.
			$free = $this->minimum - array_sum($this->required[0]);
			foreach ($this->required as $counts) {
				$bound = $free * log($alphabet, 2);
				foreach ($counts as $i => $count) {
					if ($count > 0) {
						$bound += $count * log(strlen($this->classes[$i]), 2);
					}
				}
				$bits = min($bits, $bound);
			}
			$choices .= ' ' . sprintf(_('At the shortest length, %s characters use the full alphabet.'), $free);
		}
		return ['bits' => (int) floor($bits), 'choices' => $choices, 'warning' => ''];
	}

	/**
	 * Generates a password that passes the configured policy checks.
	 *
	 * @param string[] $userNames user names to exclude
	 * @param string[] $otherUserAttrs additional values for the policy check
	 * @throws LAMException no valid password could be generated
	 */
	public function generateChecked(array $userNames = [], array $otherUserAttrs = []): string {
		// An invalid profile must not cause an unbounded number of remote checks.
		$attempts = empty($_SESSION['cfgMain']->externalPwdCheckUrl) ? 100 : 3;
		for ($i = 0; $i < $attempts; $i++) {
			$password = $this->generate();
			$result = checkPasswordStrength($password, $userNames, $otherUserAttrs);
			if ($result->isValid()) {
				return $password;
			}
		}
		throw new LAMException(_('Unable to generate a password that matches the password policy.') . ' ' . $result->getTextMessage());
	}

	/**
	 * Generates a candidate. The caller checks the policy for the complete password.
	 */
	public function generate(): string {
		$s = $this->settings;
		if ($s['mode'] === 'random') {
			if ($s['lengthMode'] !== 'legacy') {
				return $this->randomCharacters();
			}
			// Preserve LAM's original automatic length for existing profiles.
			if ($s['alphabet'] === count_chars(getRandomPasswordAlphabets()[0], 3)) {
				return generateRandomPassword(14, false);
			}
			$length = array_sum(getRandomPasswordLengths(14));
			return $this->random->getBytesFromString($s['alphabet'], $length);
		}
		$count = (int) $s['count'];
		$digits = (int) $s['digits'];
		$numbers = ($digits === 0) ? '' : $this->random->getBytesFromString($this->digits, $digits);
		$password = ($s['position'] === 'start') ? $numbers : '';
		for ($i = 0; $i < $count; $i++) {
			if (($i > 0) && ($s['position'] !== 'suffix')) {
				if ($s['position'] === 'between') {
					// Distribute the requested digits over the gaps, including any remainder.
					$size = intdiv($digits, $count - 1) + (($i <= ($digits % ($count - 1))) ? 1 : 0);
					$password .= substr($numbers, 0, $size);
					$numbers = substr($numbers, $size);
				}
				$password .= $this->separator();
			}
			$password .= $this->nextPart($i === 0);
		}
		if (($s['position'] === 'suffix') && ($numbers !== '')) {
			$password .= $this->separator();
		}
		return in_array($s['position'], ['end', 'suffix'], true) ? $password . $numbers : $password;
	}

}
