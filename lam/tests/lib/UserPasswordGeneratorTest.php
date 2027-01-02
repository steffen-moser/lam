<?php

use LAM\TYPES\ConfiguredType;
use PHPUnit\Framework\TestCase;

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

include_once __DIR__ . '/../../lib/security.inc';
include_once __DIR__ . '/../../lib/modules/posixGroup.inc';

class UserPasswordGeneratorTest extends TestCase {

	private array $session;
	private ?string $wordFile = null;

	protected function setUp(): void {
		$this->session = $_SESSION ?? [];
		$_SESSION['config'] = new LAMConfig();
		$_SESSION['cfgMain'] = new LAMCfgMain();
		$_SESSION['cfgMain']->externalPwdCheckUrl = '';
	}

	protected function tearDown(): void {
		$_SESSION = $this->session;
		if ($this->wordFile !== null) {
			unlink($this->wordFile);
		}
	}

	public function testLegacyAndPolicyLength(): void {
		$config = $_SESSION['config'];
		$config->setPwdPolicyMinLength('16');
		$config->setPwdPolicyMinLowercase('1');
		$config->setPwdPolicyMinUppercase('1');
		$config->setPwdPolicyMinNumeric('1');
		$config->setPwdPolicyMinSymbolic('1');
		$this->assertSame(20, strlen(generateUserPassword()));
		$config->setPasswordGenerator(['lengthMode' => 'legacy', 'avoid' => 'true', 'length' => '14']);
		$this->assertSame(20, strlen(generateUserPassword()));
		$config->setPasswordGenerator(['lengthMode' => 'policy', 'length' => '14', 'maxTotalLength' => '15']);
		$this->assertSame(16, strlen(generateUserPassword()));
	}

	public function testAutomaticLengthRespectsGlobalMinimum(): void {
		$_SESSION['cfgMain']->passwordMinLength = 24;
		$_SESSION['config']->setPasswordGenerator(['alphabet' => 'AB']);
		$this->assertMatchesRegularExpression('/^[AB]{24}$/', generateUserPassword());
	}

	public function testMinimumLengthFollowsPolicy(): void {
		$config = $_SESSION['config'];
		$_SESSION['cfgMain']->passwordMinLength = 22;
		$config->setPasswordGenerator(['lengthMode' => 'policy']);
		$this->assertSame(22, strlen(generateUserPassword()));
		$config->setPwdPolicyMinLength('16');
		$this->assertSame(16, strlen(generateUserPassword()));
	}

	public function testFixedLength(): void {
		$config = $_SESSION['config'];
		$config->setPwdPolicyMinLength('16');
		$config->setPasswordGenerator(['lengthMode' => 'fixed', 'length' => '18', 'maxTotalLength' => '15']);
		$this->assertSame(18, strlen(generateUserPassword()));
		$this->expectException(LAMException::class);
		$config->setPasswordGenerator(['lengthMode' => 'fixed', 'length' => '14']);
	}

	public function testLengthRange(): void {
		$config = $_SESSION['config'];
		$config->setPwdPolicyMinLength('16');
		$config->setPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '20', 'alphabet' => 'Ab.5']);
		for ($i = 0; $i < 20; $i++) {
			$this->assertMatchesRegularExpression('/^[Ab.5]{16,20}$/', generateUserPassword());
		}
		$config->setPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '16', 'length' => '18']);
		$this->assertSame(16, strlen(generateUserPassword()));
		$this->expectException(LAMException::class);
		$config->setPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '15']);
	}

	public function testPreviewUsesEffectiveLengths(): void {
		$_SESSION['config']->setPwdPolicyMinLength('16');
		$settings = ['lengthMode' => 'range', 'maxTotalLength' => '20'];
		$generator = new UserPasswordGenerator($settings);
		$this->assertSame(sprintf(_('%s to %s characters'), 16, 20), $generator->getDescription());
		$this->assertMatchesRegularExpression('/^.{16,20}$/', $generator->generateChecked());
		$_SESSION['config']->setPwdPolicyMinLength('20');
		$generator = new UserPasswordGenerator($settings);
		$this->assertSame(sprintf(_('Exactly %s characters'), 20), $generator->getDescription());
		$this->assertSame(20, strlen($generator->generateChecked()));
	}

	public function testEntropyUsesShortestLengthAndFilteredPools(): void {
		$config = $_SESSION['config'];
		$config->setPwdPolicyMinLength('16');
		$config->setPwdPolicyMinLowercase('1');
		$config->setPwdPolicyMinUppercase('1');
		$config->setPwdPolicyMinNumeric('1');
		$config->setPwdPolicyMinSymbolic('1');
		$settings = ['lengthMode' => 'range', 'maxTotalLength' => '20'];
		// 65^12 * 26 * 26 * 10 * 3 lies between 2^86 and 2^87.
		$this->assertSame(86, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['avoid'] = 'true';
		// Excluding o, l, O, I, 0 and 1 leaves 59^12 * 24 * 24 * 8 * 3.
		$this->assertSame(84, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['maxTotalLength'] = '16';
		$this->assertSame(84, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		// The original calculation adds four draws to the 16 free ones.
		// Allow for modulo rounding before taking the final whole bits.
		// The bound is just below log2(65^16 * 26^2 * 10 * 3).
		$this->assertSame(110, (new UserPasswordGenerator([]))->getEntropyEstimate()['bits']);
		// The filtered alphabet keeps the old length, with 16 free draws.
		$this->assertSame(107, (new UserPasswordGenerator(['avoid' => 'true']))->getEntropyEstimate()['bits']);
	}

	public function testEstimateBeforeRounding(): void {
		$settings = ['lengthMode' => 'fixed', 'length' => '2', 'alphabet' => 'abcde'];
		$before = (new UserPasswordGenerator($settings))->getEntropyEstimate();
		$settings['alphabet'] = 'abcd';
		$after = (new UserPasswordGenerator($settings))->getEntropyEstimate();
		// 25 and 16 equally likely outcomes both give four whole bits.
		$this->assertSame(4, $before['bits']);
		$this->assertSame(4, $after['bits']);
		$this->assertLessThan($before['unrounded'], $after['unrounded']);
	}

	public function testOriginalGeneratorWithPossibleRejection(): void {
		$_SESSION['cfgMain']->passwordMinClasses = 3;
		$estimate = (new UserPasswordGenerator([]))->getEntropyEstimate();
		$this->assertNull($estimate['bits']);
		$this->assertNull($estimate['unrounded']);
		$this->assertNotEmpty($estimate['warning']);
	}

	public function testOriginalDrawsUseTheMostLikelyCharacter(): void {
		// Fourteen independent choices from 65 characters. The largest
		// bucket has one more input than the smallest one.
		$estimate = (new UserPasswordGenerator([]))->getEntropyEstimate();
		$inputs = 2 ** 48;
		$largest = intdiv($inputs, 65) + 1;
		$this->assertEqualsWithDelta(-log(($largest / $inputs) ** 14, 2), $estimate['unrounded'], 1e-13);
		$this->assertLessThan(14 * log(65, 2), $estimate['unrounded']);
	}

	public function testEntropyWithUnequalProbabilities(): void {
		// Enumerate the 2 * 3 draws and both orders. "aa" occurs twice
		// but "aC" only once. Counting eight distinct outputs as three
		// bits would overstate the bound. The largest probability is 2/12.
		$_SESSION['config']->setPwdPolicyMinLowercase('1');
		$settings = ['lengthMode' => 'fixed', 'length' => '2', 'alphabet' => 'aabbC'];
		$generator = new UserPasswordGenerator($settings);
		$outputs = [];
		foreach (['a', 'b'] as $lower) {
			foreach (['a', 'b', 'C'] as $free) {
				$outputs[] = $lower . $free;
				$outputs[] = $free . $lower;
			}
		}
		$counts = array_count_values($outputs);
		$this->assertCount(8, $counts);
		$this->assertSame(2, max($counts));
		$this->assertSame(2, $generator->getEntropyEstimate()['bits']);
		$this->assertLessThanOrEqual(log(count($outputs) / max($counts), 2), $generator->getEntropyEstimate()['bits']);
	}

	public function testEntropyOfSyllablesAndFormatting(): void {
		$settings = ['mode' => 'syllables', 'count' => '4', 'digits' => '3', 'avoid' => 'true', 'symbols' => '.-'];
		// 18 * 4 * 11 choices for the first syllable and 17 * 4 * 11
		// for later ones. Uppercase L is allowed, lowercase l is excluded.
		$estimate = (new UserPasswordGenerator($settings))->getEntropyEstimate();
		$this->assertStringContainsString('792', $estimate['choices']);
		$this->assertStringContainsString('748', $estimate['choices']);
		$this->assertSame(50, $estimate['bits']);
		$settings['case'] = 'all';
		$settings['symbols'] = '.-.-';
		// Duplicating the two separators must not create extra choices.
		$this->assertSame(50, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['position'] = 'suffix';
		$this->assertSame(48, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['digits'] = '0';
		$this->assertSame(38, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
	}

	public function testEntropyUsesLeastFavourableClassCombination(): void {
		$_SESSION['cfgMain']->passwordMinClasses = 1;
		// Either pool can supply the required character. Only one capital is available.
		$settings = ['lengthMode' => 'fixed', 'length' => '3', 'alphabet' => 'abcD'];
		$this->assertSame(4, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$_SESSION['cfgMain']->passwordMinClasses = 2;
		$settings['length'] = '2';
		$settings['alphabet'] = 'aB';
		// No credit for shuffling the two fixed characters.
		$this->assertSame(0, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
	}

	public function testPreviewChecksCompletePassword(): void {
		$generator = new UserPasswordGenerator(['mode' => 'syllables', 'count' => '3']);
		$this->assertSame(sprintf(_('%s syllables'), 3), $generator->getDescription());
		// A change after construction must still be enforced on the result.
		$_SESSION['config']->setPwdPolicyMinLength('30');
		$this->expectException(LAMException::class);
		$generator->generateChecked();
	}

	public function testSyllablesMustMeetEditedPolicy(): void {
		$edited = new LAMConfig();
		$edited->setPwdPolicyMinUppercase('1');
		$this->expectException(LAMException::class);
		$edited->setPasswordGenerator(['mode' => 'syllables', 'case' => 'lower']);
	}

	public function testSuffixNeedsDigitsForSeparator(): void {
		$_SESSION['cfgMain']->passwordMinSymbol = 1;
		$settings = ['mode' => 'syllables', 'position' => 'suffix', 'digits' => '1'];
		$_SESSION['config']->setPasswordGenerator($settings);
		$settings['digits'] = '0';
		$this->expectException(LAMException::class);
		$_SESSION['config']->setPasswordGenerator($settings);
	}

	public function testOnlyTheLongestWordsMeetThePolicy(): void {
		$name = $this->createWordList("reed\nriver\n");
		$settings = ['mode' => 'words', 'list' => $name, 'count' => '2', 'digits' => '0'];
		$edited = new LAMConfig();
		$edited->setPwdPolicyMinLength('11');
		$edited->setPasswordGenerator($settings);
		// Two five-letter words plus one hyphen fit. A shorter word
		// would cause rejection, so the preview must not claim a bound.
		$estimate = (new UserPasswordGenerator($settings, $edited))->getEntropyEstimate();
		$this->assertNull($estimate['bits']);
		$this->assertNull($estimate['unrounded']);
		$edited->setPwdPolicyMinLength('12');
		$this->expectException(LAMException::class);
		$edited->setPasswordGenerator($settings);
	}

	public function testCustomAlphabetWithPreviousLength(): void {
		$edited = new LAMConfig();
		$edited->setPwdPolicyMinNumeric('10');
		$settings = ['lengthMode' => 'legacy', 'alphabet' => 'a1'];
		$edited->setPasswordGenerator($settings);
		$password = (new UserPasswordGenerator($settings, $edited))->generate();
		$this->assertSame(24, strlen($password));
		$this->assertGreaterThanOrEqual(10, substr_count($password, '1'));
		// Excluding 1 leaves two letters but no eligible digit.
		$settings['alphabet'] = 'ab1';
		$settings['avoid'] = 'true';
		$this->expectException(LAMException::class);
		$edited->setPasswordGenerator($settings);
	}

	public function testProfileBeingEdited(): void {
		$_SESSION['config']->setPwdPolicyMinLength('30');
		$edited = new LAMConfig();
		$edited->setPwdPolicyMinLength('16');
		$this->assertSame(16, strlen((new UserPasswordGenerator([], $edited))->generate()));
		$edited->setPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '16']);
		$this->expectException(LAMException::class);
		$edited->setPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '15']);
	}

	public function testPolicyRequiresMinimumLength(): void {
		$_SESSION['cfgMain']->passwordMinClasses = 4;
		$this->expectException(LAMException::class);
		new UserPasswordGenerator(['lengthMode' => 'policy']);
	}

	public function testRangeRequiresMinimumLength(): void {
		$_SESSION['cfgMain']->passwordMinLength = 16;
		$_SESSION['config']->setPwdPolicyMinLength('0');
		$this->expectException(LAMException::class);
		new UserPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '20']);
	}

	public function testInvalidLengthMode(): void {
		$this->expectException(LAMException::class);
		new UserPasswordGenerator(['lengthMode' => 'unknown']);
	}

	public function testFixedLengthRequired(): void {
		$this->expectException(LAMException::class);
		new UserPasswordGenerator(['lengthMode' => 'fixed']);
	}

	public function testMaximumLengthRequired(): void {
		$_SESSION['config']->setPwdPolicyMinLength('16');
		$this->expectException(LAMException::class);
		new UserPasswordGenerator(['lengthMode' => 'range']);
	}

	public function testMandatoryCharactersCountTowardsLength(): void {
		$config = $_SESSION['config'];
		$_SESSION['cfgMain']->passwordMinClasses = 4;
		$_SESSION['cfgMain']->passwordMinUpper = 6;
		$_SESSION['cfgMain']->passwordMinNumeric = 10;
		$config->setPwdPolicyMinNumeric('5');
		$config->setPwdPolicyMinLowercase('4');
		$config->setPwdPolicyMinLength('14');
		$config->setPasswordGenerator(['lengthMode' => 'policy', 'alphabet' => 'aB3.']);
		$characters = str_split(generateUserPassword());
		sort($characters);
		$this->assertSame('.33333BBBBBBaaaa', implode('', $characters));
		$this->expectException(LAMException::class);
		$config->setPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '15']);
	}

	public function testPartialCharacterRules(): void {
		$config = $_SESSION['config'];
		$global = $_SESSION['cfgMain'];
		$global->passwordMinClasses = 3;
		$global->passwordMinLower = 4;
		$global->passwordMinUpper = 4;
		$global->passwordMinNumeric = 4;
		$global->passwordMinSymbol = 4;
		$global->checkedRulesCount = 3;
		$global->passwordMinLength = 8;
		$settings = ['lengthMode' => 'range', 'maxTotalLength' => '9', 'alphabet' => 'aB3'];
		$config->setPasswordGenerator($settings);
		$this->assertSame(9, strlen(generateUserPassword()));
		$global->checkedRulesCount = -1;
		$this->expectException(LAMException::class);
		$config->setPasswordGenerator($settings);
	}

	public function testRandomAlphabet(): void {
		$generator = new UserPasswordGenerator(['lengthMode' => 'fixed', 'alphabet' => '0Oo1IlAB.', 'avoid' => 'true', 'length' => '30']);
		$this->assertMatchesRegularExpression('/^[AB.]{30}$/', $generator->generate());
	}

	public function testAmbiguousCharactersAllowed(): void {
		$generator = new UserPasswordGenerator(['lengthMode' => 'fixed', 'alphabet' => '01', 'avoid' => 'false', 'length' => '20']);
		$this->assertMatchesRegularExpression('/^[01]{20}$/', $generator->generate());
	}

	public function testMissingAlphabet(): void {
		$this->expectException(LAMException::class);
		new UserPasswordGenerator(['mode' => 'random', 'alphabet' => '0Oo1Il', 'avoid' => 'true']);
	}

	public function testSyllables(): void {
		$generator = new UserPasswordGenerator([
			'mode' => 'syllables', 'count' => '3', 'case' => 'all', 'avoid' => 'true',
			'position' => 'between', 'digits' => '5', 'symbols' => '.-'
		]);
		$password = $generator->generate();
		$this->assertMatchesRegularExpression('/^[A-Z][a-z]{2}[2-9]{3}[.-][A-Z][a-z]{2}[2-9]{2}[.-][A-Z][a-z]{2}$/', $password);
		$this->assertDoesNotMatchRegularExpression('/[0Oo1Il]/', $password);
	}

	private function createWordList(string $words): string {
		$dir = __DIR__ . '/../../lib/passwords';
		if (!is_dir($dir)) {
			mkdir($dir);
		}
		$name = 'test-' . bin2hex(random_bytes(8));
		$this->wordFile = $dir . '/' . $name . '.txt';
		file_put_contents($this->wordFile, $words);
		return $name;
	}

	public function testWords(): void {
		$name = $this->createWordList("Horse\nZebra\nDuck\nTiger\nApple\nRabbit\nZEBRA\n");
		$generator = new UserPasswordGenerator([
			'mode' => 'words', 'list' => $name, 'minLength' => '5', 'maxLength' => '5',
			'count' => '3', 'avoid' => 'true', 'symbols' => '', 'digits' => '0'
		]);
		$this->assertSame(sprintf(_('%s words'), 3), $generator->getDescription());
		$this->assertSame(3, $generator->getEntropyEstimate()['bits']);
		$this->assertMatchesRegularExpression('/^(Zebra|Tiger)(zebra|tiger){2}$/', $generator->generate());
	}

	public function testExcludedLettersDependOnCapitalization(): void {
		$name = $this->createWordList("lachs\nlaune\ninnen\nimmer\n");
		$generator = new UserPasswordGenerator(['mode' => 'words', 'list' => $name,
			'count' => '2', 'case' => 'first', 'avoid' => 'true', 'digits' => '0']);
		$this->assertMatchesRegularExpression('/^(Lachs|Laune)-(innen|immer)$/', $generator->generate());
		$this->assertSame(2, $generator->getEntropyEstimate()['bits']);
	}

	public function testDifferentWordCountsForFirstAndLaterPositions(): void {
		$name = $this->createWordList("lake\nlime\nreed\nREED\nsand\n");
		$settings = ['mode' => 'words', 'list' => $name, 'case' => 'first',
			'count' => '3', 'digits' => '0', 'avoid' => 'true'];
		// Lake, Lime, Reed and Sand can start the password. Only reed and
		// sand can follow. The fixed hyphens leave 4 * 2 * 2 = 16 outputs.
		$this->assertSame(4, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['symbols'] = '.-';
		// Choosing between two separators in each gap adds two bits.
		$this->assertSame(6, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
	}

	public function testDigitsMustSeparateEveryPairOfWords(): void {
		$name = $this->createWordList("sun\nsunset\n");
		$settings = ['mode' => 'words', 'list' => $name, 'count' => '3', 'case' => 'lower',
			'position' => 'between', 'symbols' => '', 'digits' => '1', 'avoid' => 'true'];
		// One digit leaves the last gap empty. The preview makes no
		// assumptions about how to split words in a custom dictionary.
		$this->assertNull((new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['digits'] = '2';
		// Three words from two entries and two digits from eight choices.
		$this->assertSame(9, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
	}

	public function testEntropyRequiresDistinctWordSequences(): void {
		$name = $this->createWordList("aaa\naaaa\n");
		$settings = ['mode' => 'words', 'list' => $name, 'count' => '2', 'symbols' => '', 'digits' => '0'];
		// Both orders of the two words give the same string without a boundary.
		$this->assertNull((new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['case'] = 'all';
		$this->assertSame(2, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$settings['case'] = 'lower';
		$settings['symbols'] = '-';
		$this->assertSame(2, (new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
		$_SESSION['config']->setPwdPolicyMinLength('8');
		$this->assertNull((new UserPasswordGenerator($settings))->getEntropyEstimate()['bits']);
	}

	public function testInvalidList(): void {
		$this->expectException(LAMException::class);
		new UserPasswordGenerator(['mode' => 'words', 'list' => '../en']);
	}

	public function testImpossiblePolicy(): void {
		$_SESSION['config']->setPwdPolicyMinLength('16');
		$_SESSION['config']->setPasswordGenerator(['lengthMode' => 'range', 'maxTotalLength' => '30']);
		$_SESSION['config']->setPwdPolicyMinLength('50');
		$this->expectException(LAMException::class);
		generateUserPassword();
	}

	public function testNamePolicy(): void {
		$_SESSION['config']->setPasswordGenerator(['mode' => 'random', 'alphabet' => 'ab']);
		$_SESSION['cfgMain']->passwordMustNotContainUser = 'true';
		$this->expectException(LAMException::class);
		generateUserPassword(['a', 'b']);
	}

	public function testTechnicalPassword(): void {
		$_SESSION['config']->setPasswordGenerator(['mode' => 'syllables', 'count' => '3']);
		$this->assertGreaterThanOrEqual(40, strlen(generateRandomPassword(40, false)));
	}

	private function editor(string $scope, array $modules): accountContainer {
		$account = new accountContainer(new ConfiguredType(null, $scope, $scope), 'test');
		(new ReflectionProperty(accountContainer::class, 'module'))->setValue($account, $modules);
		return $account;
	}

	private function request(array $modules): array {
		return ['password1' => '', 'password2' => '', 'random' => 'true', 'modules' => $modules];
	}

	public function testOnlyUsersGetTheProfileFormat(): void {
		$_SESSION['config']->setPasswordGenerator(['lengthMode' => 'fixed', 'length' => '37']);
		$input = $this->request(['password_cb_test']);
		foreach (['user' => 37, 'group' => strlen(generateRandomPassword())] as $scope => $length) {
			$account = $this->editor($scope, ['test' => new PasswordTestModule()]);
			$result = $account->setNewPassword($input);
			$this->assertSame('false', $result['errorsOccurred']);
			$this->assertSame($length, $account->getAccountModules()['test']->length);
		}
	}

	public function testNoPasswordWithoutSelectedModule(): void {
		$account = $this->editor('user', ['test' => new PasswordTestModule()]);
		$missing = $this->request([]);
		unset($missing['modules']);
		foreach ([$missing, $this->request([]), $this->request(['password_cb_unknown'])] as $input) {
			$result = $account->setNewPassword($input);
			$this->assertSame('true', $result['errorsOccurred']);
			$this->assertStringNotContainsString(_('The password was set to:'), $result['messages']);
		}
	}

	public function testRejectedPasswordDoesNotChangeTheEditor(): void {
		$account = $this->editor('user', ['first' => new PasswordTestModule(), 'second' => new PasswordTestModule(true)]);
		$result = $account->setNewPassword($this->request(['password_cb_first', 'password_cb_second']));
		$this->assertSame('true', $result['errorsOccurred']);
		$this->assertStringNotContainsString(_('The password was set to:'), $result['messages']);
		foreach ($account->getAccountModules() as $module) {
			$this->assertSame(0, $module->length);
		}
	}

	public function testSecondChangeClearsPendingNotifications(): void {
		$account = $this->editor('user', ['test' => new PasswordTestModule()]);
		$fields = ['sendPasswordViaMail', 'sendPasswordViaSms', 'sendPasswordViaMailAlternateAddress'];
		foreach ($fields as $field) {
			(new ReflectionProperty(accountContainer::class, $field))->setValue($account, 'previous');
		}
		$result = $account->setNewPassword($this->request(['password_cb_test']));
		$this->assertSame('false', $result['errorsOccurred']);
		foreach ($fields as $field) {
			$this->assertNull((new ReflectionProperty(accountContainer::class, $field))->getValue($account));
		}
	}

}

/**
 * Simulate a module that updates its attributes before checking the password
 * history. Only the length is needed to observe a pending change.
 */
class PasswordTestModule extends posixGroup {

	public int $length = 0;

	public function __construct(private bool $reject = false) {
	}

	public function passwordChangeRequested(string $password, array $modules, bool $forcePasswordChange): array {
		$this->length = strlen($password);
		return $this->reject ? [['ERROR', 'Rejected']] : [];
	}

}
