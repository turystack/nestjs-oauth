import { describeEnvNamesInDocs } from '@turystack/nestjs-config/testing'

describeEnvNamesInDocs({
	notEnv: [
		'S256',
	],
	testFileUrl: import.meta.url,
})
